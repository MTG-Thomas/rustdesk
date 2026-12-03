//! Strict native key exchange for the private paired stream.

use base::message_proto::{message, Message, SignedId};
use hbb_common::{
    anyhow::anyhow,
    bail,
    config::CONNECT_TIMEOUT,
    protobuf::Message as _,
    rendezvous_proto::IdPk,
    sodiumoxide::crypto::box_,
    tcp::{Encrypt, KxTranscript, KX_VERSION_LATEST},
    timeout, ResultType, Stream,
};
use quick_support_guard::native_peer::PeerSigner;

pub(crate) async fn accept(
    stream: &mut Stream,
    receiver_id: String,
    signer: PeerSigner,
) -> ResultType<()> {
    let (public, secret) = box_::gen_keypair();
    let offer = IdPk {
        id: receiver_id,
        pk: public.0.to_vec().into(),
        kx_version: KX_VERSION_LATEST,
        ..Default::default()
    };
    let mut message = Message::new();
    message.set_signed_id(SignedId {
        id: signer.sign_offer(&offer.write_to_bytes()?).into(),
        ..Default::default()
    });
    drop(signer);
    timeout(CONNECT_TIMEOUT, stream.send(&message)).await??;
    let frame = timeout(CONNECT_TIMEOUT, stream.next())
        .await?
        .ok_or_else(|| anyhow!("Quick Support key exchange closed"))??;
    let Some(message::Union::PublicKey(response)) = Message::parse_from_bytes(&frame)?.union else {
        bail!("Quick Support key exchange reply is invalid");
    };
    if response.kx_version != KX_VERSION_LATEST
        || response.asymmetric_value.len() != box_::PUBLICKEYBYTES
    {
        bail!("Quick Support key exchange reply is invalid");
    }
    let key = Encrypt::decode(
        &response.symmetric_value,
        &response.asymmetric_value,
        &secret,
    )?;
    stream.set_negotiated_key(
        key,
        false,
        &KxTranscript {
            initiator_pk: &response.asymmetric_value,
            responder_pk: &public.0,
            advertised: KX_VERSION_LATEST,
            picked: KX_VERSION_LATEST,
        },
    )
}

#[cfg(any(windows, test))]
pub(crate) async fn authenticate_receiver(
    stream: &mut Stream,
    receiver_id: &str,
    native_key: &[u8; 32],
) -> ResultType<()> {
    use base::message_proto::PublicKey;
    use hbb_common::{
        config::READ_TIMEOUT,
        sodiumoxide::crypto::{scalarmult::curve25519, sign},
    };

    stream.set_max_packet_length(16_384);
    let frame = timeout(READ_TIMEOUT, stream.next())
        .await?
        .ok_or_else(|| anyhow!("Quick Support receiver closed during key exchange"))??;
    let Some(message::Union::SignedId(signed)) = Message::parse_from_bytes(&frame)?.union else {
        bail!("Quick Support receiver identity is missing");
    };
    let offer = IdPk::parse_from_bytes(
        &sign::verify(&signed.id, &sign::PublicKey(*native_key))
            .map_err(|_| anyhow!("Quick Support receiver signature is invalid"))?,
    )?;
    if offer.id != receiver_id
        || !offer.dtls_fingerprint.is_empty()
        || offer.kx_version != KX_VERSION_LATEST
    {
        bail!("Quick Support receiver identity does not match the grant");
    }
    let public: [u8; 32] = offer.pk.as_ref().try_into()?;
    // Reject low-order public points before using the infallible RustDesk box
    // constructor. The exact same point is then used for the normal split KX.
    let _ = curve25519::scalarmult(
        &curve25519::Scalar([1; 32]),
        &curve25519::GroupElement(public),
    )
    .map_err(|_| anyhow!("Quick Support receiver key is invalid"))?;
    let (asymmetric_value, symmetric_value, key) = crate::common::create_symmetric_key_msg(public);
    let mut message = Message::new();
    message.set_public_key(PublicKey {
        asymmetric_value: asymmetric_value.clone(),
        symmetric_value,
        kx_version: KX_VERSION_LATEST,
        ..Default::default()
    });
    timeout(CONNECT_TIMEOUT, stream.send(&message)).await??;
    stream.set_negotiated_key(
        key,
        true,
        &KxTranscript {
            initiator_pk: &asymmetric_value,
            responder_pk: &public,
            advertised: KX_VERSION_LATEST,
            picked: KX_VERSION_LATEST,
        },
    )?;
    stream.set_max_packet_length(usize::MAX);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::{
        sodiumoxide::{self, crypto::sign},
        tcp::FramedStream,
        tokio,
    };

    fn fixture() -> (Stream, Stream, PeerSigner, [u8; 32]) {
        sodiumoxide::init().unwrap();
        let (public, _) = sign::keypair_from_seed(&sign::Seed([8; 32]));
        let seed = [&b"QSP1"[..], &[8; 32]].concat();
        let signer = PeerSigner::read(&mut seed.as_slice(), &public.0).unwrap();
        let (a, b) = tokio::io::duplex(16_384);
        let addr = "127.0.0.1:0".parse().unwrap();
        (
            Stream::Tcp(FramedStream::from(a, addr)),
            Stream::Tcp(FramedStream::from(b, addr)),
            signer,
            public.0,
        )
    }

    #[tokio::test]
    async fn quick_support_peer_exchange_needs_the_pinned_receiver_and_uses_split_keys() {
        let (mut receiver, mut technician, signer, key) = fixture();
        let (local, remote) = tokio::join!(
            accept(&mut receiver, "fixture".into(), signer),
            authenticate_receiver(&mut technician, "fixture", &key)
        );
        local.unwrap();
        remote.unwrap();
        assert!(receiver.is_secured() && technician.is_secured());
        let mut sent = Message::new();
        sent.set_signed_id(SignedId {
            id: b"encrypted payload".to_vec().into(),
            ..Default::default()
        });
        technician.send(&sent).await.unwrap();
        let plain = receiver.next().await.unwrap().unwrap();
        assert_eq!(Message::parse_from_bytes(&plain).unwrap(), sent);
        receiver.send(&sent).await.unwrap();
        let plain = technician.next().await.unwrap().unwrap();
        assert_eq!(Message::parse_from_bytes(&plain).unwrap(), sent);
    }

    #[tokio::test]
    async fn quick_support_peer_exchange_refuses_signed_legacy_key_exchange() {
        let (mut receiver, mut technician, signer, key) = fixture();
        let (public, _) = box_::gen_keypair();
        let offer = IdPk {
            id: "fixture".into(),
            pk: public.0.to_vec().into(),
            kx_version: 0,
            ..Default::default()
        };
        let mut message = Message::new();
        message.set_signed_id(SignedId {
            id: signer.sign_offer(&offer.write_to_bytes().unwrap()).into(),
            ..Default::default()
        });
        receiver.send(&message).await.unwrap();
        assert!(authenticate_receiver(&mut technician, "fixture", &key)
            .await
            .is_err());
        assert!(!technician.is_secured());
    }

    #[tokio::test]
    async fn quick_support_peer_exchange_refuses_wrong_receiver_or_signing_key() {
        for wrong_key in [false, true] {
            let (mut receiver, mut technician, signer, actual) = fixture();
            let id = if wrong_key {
                "fixture"
            } else {
                "wrong receiver"
            };
            let key = if wrong_key { [7; 32] } else { actual };
            let peer =
                tokio::spawn(async move { accept(&mut receiver, "fixture".into(), signer).await });
            assert!(authenticate_receiver(&mut technician, id, &key)
                .await
                .is_err());
            drop(technician);
            assert!(peer.await.unwrap().is_err());
        }
    }
}
