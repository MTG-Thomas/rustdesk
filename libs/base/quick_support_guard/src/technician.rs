//! Technician receipts for the Provider-owned paired relay.

use crate::{
    decode_native_key, verify_token, Denied, Grant, WorkstationKey, WorkstationLogin, AUDIENCE,
    MAX_GRANT_SECONDS,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

const RELAY_URL: &str = "wss://quick-support-api.midtowntg.com/ws/relay";
const MAX_RELAY_MS: u64 = 630_000;
const MAX_GRANT_BYTES: usize = 4096;

/// Holds the public context of one Pair/Grant invocation sequence. The host
/// retains the same non-exported RSA key until both responses have been opened.
pub struct TechnicianAttempt {
    session_id: String,
    lease_id: String,
    nonce: String,
    recipient: Value,
    started_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayReceipt {
    session_id: String,
    lease_id: String,
    expires_at: u64,
    qualified: bool,
    mode: String,
    relay_url: String,
    envelope: RelayEnvelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayEnvelope {
    algorithm: String,
    ciphertext: String,
    label: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantReceipt {
    session_id: String,
    lease_id: String,
    nonce: String,
    generation: String,
    receiver_id: String,
    envelope: GrantEnvelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantEnvelope {
    algorithm: String,
    wrapped_key: String,
    iv: String,
    ciphertext: String,
    label: String,
}

#[derive(Serialize)]
struct RelayLabel<'a> {
    contract: &'static str,
    lease_id: &'a str,
    session_id: &'a str,
    expires_at: u64,
}

#[derive(Serialize)]
struct GrantLabel<'a> {
    contract: &'static str,
    session_id: &'a str,
    lease_id: &'a str,
    nonce: &'a str,
    generation: &'a str,
    receiver_id: &'a str,
}

pub struct PairedRelay {
    session_id: String,
    lease_id: String,
    received_at_ms: u64,
    expires_at_ms: u64,
    ticket: String,
}

impl PairedRelay {
    pub fn remaining_ms(&self, now_ms: u64) -> Result<u64, Denied> {
        if now_ms < self.received_at_ms || now_ms >= self.expires_at_ms {
            return Err(Denied);
        }
        Ok(self.expires_at_ms - now_ms)
    }

    /// Consume this one relay ticket at the fixed WSS endpoint.
    pub fn into_upgrade(self, now_ms: u64) -> Result<(&'static str, String, u64), Denied> {
        self.remaining_ms(now_ms)?;
        Ok((RELAY_URL, self.ticket, self.expires_at_ms))
    }
}

pub struct PreparedTechnician {
    pub relay: PairedRelay,
    pub receiver_id: String,
    pub generation: String,
    pub native_key: [u8; 32],
    pub grant_expires_at: u64,
    pub login: WorkstationLogin,
}

/// One borrowed key opener, retaining the same RSA key across both responses.
pub trait TechnicianOpener {
    fn open_oaep(&self, label: &[u8], ciphertext: &[u8; 256]) -> Result<Vec<u8>, Denied>;
    fn open_grant(
        &self,
        label: &[u8],
        wrapped_key: &[u8; 256],
        iv: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Denied>;
}

pub struct TechnicianIdentity<'a> {
    pub issuer: &'a str,
    pub issuer_key: &'a [u8; 32],
    pub technician_id: &'a str,
    pub workstation: WorkstationKey,
}

impl TechnicianAttempt {
    pub fn new(
        session_id: Uuid,
        lease_id: Uuid,
        nonce: &[u8; 32],
        modulus: &[u8; 256],
        started_ms: u64,
    ) -> Result<Self, Denied> {
        if session_id.is_nil()
            || lease_id.is_nil()
            || modulus[0] < 128
            || modulus[255].is_multiple_of(2)
        {
            return Err(Denied);
        }
        let url64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        Ok(Self {
            session_id: session_id.to_string(),
            lease_id: lease_id.to_string(),
            nonce: url64.encode(nonce),
            recipient: json!({"kty": "RSA", "n": url64.encode(modulus), "e": "AQAB"}),
            started_ms,
        })
    }

    pub fn prepare_input(&self) -> Value {
        let mut recipient = self.recipient.clone();
        recipient["delivery"] = json!("technician");
        json!({"session_id": self.session_id, "request_id": self.lease_id, "recipient": recipient})
    }

    pub fn grant_input(&self) -> Value {
        json!({
            "session_id": self.session_id,
            "lease_id": self.lease_id,
            "nonce": self.nonce,
            "recipient": self.recipient,
        })
    }

    pub fn accept_relay(
        &self,
        value: Value,
        now_ms: u64,
        opener: &impl TechnicianOpener,
    ) -> Result<PairedRelay, Denied> {
        let data: RelayReceipt = serde_json::from_value(value).map_err(|_| Denied)?;
        if data.session_id != self.session_id
            || data.lease_id != self.lease_id
            || data.qualified
            || data.mode != "paired-relay"
            || data.relay_url != RELAY_URL
            || now_ms < self.started_ms
            || data.expires_at <= now_ms
            || data.expires_at.saturating_sub(self.started_ms) > MAX_RELAY_MS
            || data.envelope.algorithm != "RSA-OAEP-256"
        {
            return Err(Denied);
        }
        let label = serde_json::to_string(&RelayLabel {
            contract: "quick-support-transport/1",
            lease_id: &self.lease_id,
            session_id: &self.session_id,
            expires_at: data.expires_at,
        })
        .map_err(|_| Denied)?;
        if data.envelope.label != label {
            return Err(Denied);
        }
        let ciphertext = decode_exact::<256>(&data.envelope.ciphertext)?;
        let ticket = String::from_utf8(opener.open_oaep(label.as_bytes(), &ciphertext)?)
            .map_err(|_| Denied)?;
        if ticket.len() != 64
            || !ticket
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Denied);
        }
        Ok(PairedRelay {
            session_id: self.session_id.clone(),
            lease_id: self.lease_id.clone(),
            received_at_ms: now_ms,
            expires_at_ms: data.expires_at,
            ticket,
        })
    }

    /// Consume the attempt. The grant and relay must identify the same session
    /// and lease. A valid JWT is also bound to the current protected workstation.
    pub fn accept_grant(
        self,
        value: Value,
        relay: PairedRelay,
        now_ms: u64,
        identity: TechnicianIdentity<'_>,
        opener: &impl TechnicianOpener,
    ) -> Result<PreparedTechnician, Denied> {
        let data: GrantReceipt = serde_json::from_value(value).map_err(|_| Denied)?;
        if data.session_id != self.session_id
            || data.lease_id != self.lease_id
            || data.nonce != self.nonce
            || !canonical_id(&data.generation)
            || !canonical_id(&data.receiver_id)
            || relay.session_id != self.session_id
            || relay.lease_id != self.lease_id
            || relay.remaining_ms(now_ms).is_err()
            || data.envelope.algorithm != "RSA-OAEP-256+A256GCM"
        {
            return Err(Denied);
        }
        let label = serde_json::to_string(&GrantLabel {
            contract: "quick-support-technician-grant/1",
            session_id: &self.session_id,
            lease_id: &self.lease_id,
            nonce: &self.nonce,
            generation: &data.generation,
            receiver_id: &data.receiver_id,
        })
        .map_err(|_| Denied)?;
        if data.envelope.label != label {
            return Err(Denied);
        }
        let wrapped_key = decode_exact::<256>(&data.envelope.wrapped_key)?;
        let iv = decode_exact::<12>(&data.envelope.iv)?;
        let ciphertext = decode_standard(&data.envelope.ciphertext, 17, MAX_GRANT_BYTES + 16)?;
        let grant = String::from_utf8(opener.open_grant(
            label.as_bytes(),
            &wrapped_key,
            &iv,
            &ciphertext,
        )?)
        .map_err(|_| Denied)?;
        let claims: Grant = verify_token(&grant, identity.issuer_key)?;
        let receiver_id = data.receiver_id;
        let now = now_ms / 1000;
        if claims.iss != identity.issuer
            || claims.aud != AUDIENCE
            || claims.sub != identity.technician_id
            || claims.session_id != self.session_id
            || claims.generation != data.generation
            || claims.receiver_id != receiver_id
            || claims.workstation_key != identity.workstation.public_key()
            || claims.jti != self.nonce
            || claims.iat > now
            || claims.nbf != claims.iat
            || claims.exp <= now
            || claims.exp.saturating_sub(claims.iat) > MAX_GRANT_SECONDS
            || claims.exp > relay.expires_at_ms / 1000
        {
            return Err(Denied);
        }
        let native_key = decode_native_key(claims.native_key.as_deref().ok_or(Denied)?)?;
        let login =
            WorkstationLogin::new(receiver_id.clone(), grant, identity.workstation.signer())?;
        Ok(PreparedTechnician {
            relay,
            receiver_id,
            generation: data.generation,
            native_key,
            grant_expires_at: claims.exp,
            login,
        })
    }
}

fn canonical_id(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

fn decode_exact<const N: usize>(value: &str) -> Result<[u8; N], Denied> {
    decode_standard(value, N, N)?.try_into().map_err(|_| Denied)
}

fn decode_standard(value: &str, min: usize, max: usize) -> Result<Vec<u8>, Denied> {
    if value.len() > max.div_ceil(3) * 4 {
        return Err(Denied);
    }
    let bytes = STANDARD.decode(value).map_err(|_| Denied)?;
    if !(min..=max).contains(&bytes.len()) || STANDARD.encode(&bytes) != value {
        return Err(Denied);
    }
    Ok(bytes)
}
