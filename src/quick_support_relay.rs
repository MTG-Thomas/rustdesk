//! The paired technician uses a single TLS relay upgrade and no discovery path.

use hbb_common::{
    bytes_codec::BytesCodec,
    futures::{SinkExt, StreamExt},
    tcp::FramedStream,
    tokio::{self, io::DuplexStream, time::Instant},
    tokio_util::{codec::Framed, sync::CancellationToken},
    verifier::client_config_safe,
    Stream,
};
use quick_support_guard::{technician::PreparedTechnician, Denied, WorkstationLogin};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{header::AUTHORIZATION, HeaderValue},
        protocol::{Message, WebSocketConfig},
    },
    Connector, WebSocketStream,
};

const MAX_PAYLOAD: usize = 4 * 1024 * 1024;
const LOCAL_BUFFER: usize = 64 * 1024;

pub(crate) struct PairedStart {
    pub(crate) prepared: PreparedTechnician,
    pub(crate) cancellation: CancellationToken,
    pub(crate) technician_id: String,
    pub(crate) relay_deadline: Instant,
    pub(crate) grant_deadline: Instant,
}

#[derive(Default)]
pub(crate) enum Route {
    #[default]
    Ordinary,
    Pending(Box<PairedStart>),
    Consumed,
}

impl Route {
    pub(crate) fn is_paired(&self) -> bool {
        !matches!(self, Self::Ordinary)
    }

    pub(crate) fn take(&mut self) -> Result<Option<PairedStart>, Denied> {
        if !self.is_paired() {
            return Ok(None);
        }
        match std::mem::replace(self, Self::Consumed) {
            Self::Pending(start) => Ok(Some(*start)),
            _ => Err(Denied),
        }
    }
}

pub(crate) struct PairedLogin {
    login: WorkstationLogin,
    technician_id: String,
    deadline: Instant,
    cancellation: CancellationToken,
}

impl PairedLogin {
    pub(crate) fn respond(
        self,
        challenge: &str,
        mut request: base::message_proto::LoginRequest,
    ) -> Result<base::message_proto::Message, Denied> {
        if self.cancellation.is_cancelled()
            || Instant::now() >= self.deadline
            || challenge.len() != 64
            || !challenge
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Denied);
        }
        request.my_id = self.technician_id;
        crate::quick_support_login::attach_login(&self.login, challenge, &mut request)?;
        let mut message = base::message_proto::Message::new();
        message.set_login_request(request);
        Ok(message)
    }
}

impl PairedStart {
    pub(crate) async fn open(self) -> Result<(Stream, PairedLogin, [u8; 32]), Denied> {
        let PreparedTechnician {
            relay,
            receiver_id,
            native_key,
            login,
            ..
        } = self.prepared;
        let wall_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Denied)?
            .as_millis()
            .try_into()
            .map_err(|_| Denied)?;
        let (url, ticket, _) = relay.into_upgrade(wall_ms)?;
        let deadline = self.grant_deadline.min(self.relay_deadline);
        if deadline <= Instant::now() || self.cancellation.is_cancelled() {
            return Err(Denied);
        }
        let mut request = url.into_client_request().map_err(|_| Denied)?;
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {ticket}")).map_err(|_| Denied)?;
        authorization.set_sensitive(true);
        request.headers_mut().insert(AUTHORIZATION, authorization);
        let connector = Connector::Rustls(client_config_safe().map_err(|_| Denied)?.into());
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_PAYLOAD))
            .max_frame_size(Some(MAX_PAYLOAD))
            .max_write_buffer_size(MAX_PAYLOAD + LOCAL_BUFFER);
        // The pinned connector performs one TLS upgrade, without a redirect
        // path or the ordinary RustDesk proxy/certificate fallback.
        let socket = tokio::select! {
            biased;
            _ = self.cancellation.cancelled() => return Err(Denied),
            _ = tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_secs(10))) => {
                return Err(Denied);
            }
            result = connect_async_tls_with_config(request, Some(config), false, Some(connector)) => {
                result.map_err(|_| Denied)?.0
            }
        };
        let (front, back) = tokio::io::duplex(LOCAL_BUFFER);
        let addr = "127.0.0.1:0".parse().map_err(|_| Denied)?;
        let mut stream = Stream::Tcp(FramedStream::from(front, addr));
        let bridge = tokio::spawn(bridge(
            socket,
            back,
            self.relay_deadline,
            self.cancellation.clone(),
        ));
        let authenticated = tokio::select! {
            biased;
            _ = self.cancellation.cancelled() => false,
            _ = tokio::time::sleep_until(deadline) => false,
            result = crate::quick_support_peer_exchange::authenticate_receiver(
                &mut stream, &receiver_id, &native_key,
            ) => result.is_ok(),
        };
        if !authenticated {
            bridge.abort();
            return Err(Denied);
        }
        // The bridge also exits when the native stream is dropped.
        Ok((
            stream,
            PairedLogin {
                login,
                technician_id: self.technician_id,
                deadline,
                cancellation: self.cancellation,
            },
            native_key,
        ))
    }
}

async fn bridge<S>(
    socket: WebSocketStream<S>,
    pipe: DuplexStream,
    deadline: Instant,
    cancellation: CancellationToken,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut codec = BytesCodec::new();
    codec.set_max_packet_length(MAX_PAYLOAD);
    let (mut pipe_out, mut pipe_in) = Framed::new(pipe, codec).split();
    let (mut to_relay, mut from_relay) = socket.split();
    let incoming = async {
        while let Some(Ok(frame)) = from_relay.next().await {
            match frame {
                Message::Binary(payload) if payload.len() <= MAX_PAYLOAD => {
                    if pipe_out.send(payload).await.is_err() {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => break,
            }
        }
    };
    let outgoing = async {
        while let Some(Ok(payload)) = pipe_in.next().await {
            if to_relay
                .send(Message::Binary(payload.freeze()))
                .await
                .is_err()
            {
                break;
            }
        }
    };
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => {}
        _ = tokio::time::sleep_until(deadline) => {}
        _ = incoming => {}
        _ = outgoing => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::{
        bytes::Bytes,
        sodiumoxide::{self, crypto::sign},
    };
    use quick_support_guard::native_peer::PeerSigner;
    use tokio::time::timeout;
    use tokio_tungstenite::{accept_async, client_async};

    async fn sockets() -> (WebSocketStream<DuplexStream>, WebSocketStream<DuplexStream>) {
        let (front, back) = tokio::io::duplex(LOCAL_BUFFER);
        let (client, server) = tokio::join!(
            client_async("ws://relay.example.test/ws/relay", front),
            accept_async(back),
        );
        (client.unwrap().0, server.unwrap())
    }

    #[tokio::test]
    async fn preserves_binary_message_boundaries_in_both_directions() {
        timeout(Duration::from_secs(3), async {
            let (client, mut server) = sockets().await;
            let (front, back) = tokio::io::duplex(LOCAL_BUFFER);
            let task = tokio::spawn(bridge(
                client,
                back,
                Instant::now() + Duration::from_secs(5),
                CancellationToken::new(),
            ));
            let mut native = Framed::new(front, BytesCodec::new());
            for payload in [Bytes::new(), Bytes::from(vec![0xf2; 20_000])] {
                server.send(Message::Binary(payload.clone())).await.unwrap();
                assert_eq!(native.next().await.unwrap().unwrap(), payload);
                native.send(payload.clone()).await.unwrap();
                assert_eq!(
                    server.next().await.unwrap().unwrap(),
                    Message::Binary(payload)
                );
            }
            drop(native);
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn paired_native_exchange_works_across_the_bridged_stream() {
        timeout(Duration::from_secs(3), async {
            sodiumoxide::init().unwrap();
            let (client, server) = sockets().await;
            let (technician, client_pipe) = tokio::io::duplex(LOCAL_BUFFER);
            let (receiver, server_pipe) = tokio::io::duplex(LOCAL_BUFFER);
            let deadline = Instant::now() + Duration::from_secs(5);
            let cancellation = CancellationToken::new();
            let client_task =
                tokio::spawn(bridge(client, client_pipe, deadline, cancellation.clone()));
            let server_task = tokio::spawn(bridge(server, server_pipe, deadline, cancellation));
            let address = "127.0.0.1:0".parse().unwrap();
            let mut technician = Stream::Tcp(FramedStream::from(technician, address));
            let mut receiver = Stream::Tcp(FramedStream::from(receiver, address));
            let seed = [42; 32];
            let (key, _) = sign::keypair_from_seed(&sign::Seed(seed));
            let key_payload = [&b"QSP1"[..], &seed].concat();
            let signer = PeerSigner::read(&mut key_payload.as_slice(), &key.0).unwrap();
            let receiver_id = "11111111-1111-4111-8111-111111111111";
            let (accepted, verified) = tokio::join!(
                crate::quick_support_peer_exchange::accept(
                    &mut receiver,
                    receiver_id.into(),
                    signer
                ),
                crate::quick_support_peer_exchange::authenticate_receiver(
                    &mut technician,
                    receiver_id,
                    &key.0,
                ),
            );
            accepted.unwrap();
            verified.unwrap();
            let expected = vec![0x77; 100_000];
            let (sent, read) = tokio::join!(receiver.send_raw(expected.clone()), technician.next());
            sent.unwrap();
            assert_eq!(read.unwrap().unwrap().as_ref(), expected);
            drop(technician);
            drop(receiver);
            client_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_expiry_and_nonbinary_input_close_the_native_stream() {
        timeout(Duration::from_secs(3), async {
            enum Shutdown {
                Cancel,
                Expire,
                Text,
            }
            for shutdown in [Shutdown::Cancel, Shutdown::Expire, Shutdown::Text] {
                let (client, mut server) = sockets().await;
                let (front, back) = tokio::io::duplex(LOCAL_BUFFER);
                let deadline = Instant::now()
                    + if matches!(shutdown, Shutdown::Expire) {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(5)
                    };
                let cancellation = CancellationToken::new();
                let task = tokio::spawn(bridge(client, back, deadline, cancellation.clone()));
                match shutdown {
                    Shutdown::Cancel => cancellation.cancel(),
                    Shutdown::Expire => {}
                    Shutdown::Text => server.send(Message::Text("invalid".into())).await.unwrap(),
                }
                let mut native = Framed::new(front, BytesCodec::new());
                assert!(native.next().await.is_none());
                task.await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn proof_requires_a_live_login_and_exact_receiver_challenge() {
        const RECEIVER: &str = "11111111-1111-4111-8111-111111111111";
        const TECHNICIAN: &str = "22222222-2222-4222-8222-222222222222";
        let challenge = "a".repeat(64);
        let deadline = Instant::now() + Duration::from_secs(5);
        let fixture = |deadline, receiver: &str| {
            (
                PairedLogin {
                    login: WorkstationLogin::new(RECEIVER.into(), "fixture-grant".into(), |_| {
                        Ok([7; 64])
                    })
                    .unwrap(),
                    technician_id: TECHNICIAN.into(),
                    deadline,
                    cancellation: CancellationToken::new(),
                },
                base::message_proto::LoginRequest {
                    username: receiver.into(),
                    ..Default::default()
                },
            )
        };
        let (login, request) = fixture(deadline, RECEIVER);
        let message = login.respond(&challenge, request).unwrap();
        let request = message.login_request();
        assert_eq!(request.my_id, TECHNICIAN);
        assert_eq!(
            request
                .quick_support_auth
                .as_ref()
                .unwrap()
                .workstation_proof
                .as_ref(),
            &[7; 64],
        );
        for invalid in ["a".repeat(63), "A".repeat(64), "z".repeat(64)] {
            let (login, request) = fixture(deadline, RECEIVER);
            assert!(login.respond(&invalid, request).is_err());
        }
        let (login, request) = fixture(deadline, "other-receiver");
        assert!(login.respond(&challenge, request).is_err());
        let (login, request) = fixture(Instant::now(), RECEIVER);
        assert!(login.respond(&challenge, request).is_err());
        let (login, request) = fixture(deadline, RECEIVER);
        login.cancellation.cancel();
        assert!(login.respond(&challenge, request).is_err());
    }

    #[test]
    fn consumed_route_never_falls_back_to_ordinary_rendezvous() {
        let mut ordinary = Route::default();
        assert!(!ordinary.is_paired());
        assert!(ordinary.take().unwrap().is_none());

        let mut consumed = Route::Consumed;
        for _ in 0..2 {
            assert!(consumed.is_paired());
            assert!(consumed.take().is_err());
        }
    }
}
