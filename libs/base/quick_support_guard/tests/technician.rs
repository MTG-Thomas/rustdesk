#[cfg(windows)]
#[path = "../../../../src/platform/quick_support_technician_crypto.rs"]
mod crypto;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use quick_support_guard::{
    proof_message,
    technician::{TechnicianAttempt, TechnicianIdentity, TechnicianOpener},
    Denied, WorkstationKey,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;

const SESSION: &str = "11111111-1111-4111-8111-111111111111";
const LEASE: &str = "22222222-2222-4222-8222-222222222222";
const GENERATION: &str = "33333333-3333-4333-8333-333333333333";
const RECEIVER: &str = "44444444-4444-4444-8444-444444444444";
const TECHNICIAN: &str = "55555555-5555-4555-8555-555555555555";
const ISSUER: &str = "https://issuer.example.test";
const RELAY: &str = "wss://quick-support-api.midtowntg.com/ws/relay";
const NOW: u64 = 1_000_000;
const UNTIL: u64 = 1_100_000;

fn attempt() -> TechnicianAttempt {
    TechnicianAttempt::new(
        SESSION.parse::<Uuid>().unwrap(),
        LEASE.parse::<Uuid>().unwrap(),
        &[5; 32],
        &[0xff; 256],
        NOW,
    )
    .unwrap()
}

fn lease_receipt() -> Value {
    json!({
        "session_id": SESSION, "lease_id": LEASE, "expires_at": UNTIL,
        "qualified": false, "mode": "paired-relay", "relay_url": RELAY,
        "envelope": {
            "algorithm": "RSA-OAEP-256",
            "ciphertext": STANDARD.encode([2; 256]),
            "label": format!(r#"{{"contract":"quick-support-transport/1","lease_id":"{LEASE}","session_id":"{SESSION}","expires_at":{UNTIL}}}"#),
        },
    })
}

fn grant_receipt() -> Value {
    let jti = URL_SAFE_NO_PAD.encode([5; 32]);
    json!({
        "session_id": SESSION, "lease_id": LEASE, "nonce": jti,
        "generation": GENERATION, "receiver_id": RECEIVER,
        "envelope": {
            "algorithm": "RSA-OAEP-256+A256GCM",
            "wrapped_key": STANDARD.encode([3; 256]),
            "iv": STANDARD.encode([4; 12]),
            "ciphertext": STANDARD.encode([6; 47]),
            "label": format!(r#"{{"contract":"quick-support-technician-grant/1","session_id":"{SESSION}","lease_id":"{LEASE}","nonce":"{jti}","generation":"{GENERATION}","receiver_id":"{RECEIVER}"}}"#),
        },
    })
}

fn workstation() -> WorkstationKey {
    static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "qs-technician-test-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut file, &[9; 32]).unwrap();
    drop(file);
    let result = WorkstationKey::load(&path);
    std::fs::remove_file(path).unwrap();
    result.unwrap()
}

fn claims() -> Value {
    json!({
        "iss": ISSUER, "aud": "rustdesk-quick-support", "sub": TECHNICIAN,
        "session_id": SESSION, "generation": GENERATION, "receiver_id": RECEIVER,
        "workstation_key": URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes()),
        "native_key": URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes()),
        "jti": URL_SAFE_NO_PAD.encode([5; 32]), "iat": 999, "nbf": 999, "exp": 1059,
    })
}

fn token(claims: Value, signer: &SigningKey) -> String {
    let payload = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"rd-qs+jwt"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    format!(
        "{payload}.{}",
        URL_SAFE_NO_PAD.encode(signer.sign(payload.as_bytes()).to_bytes())
    )
}

struct Opener(String);
impl TechnicianOpener for Opener {
    fn open_oaep(&self, label: &[u8], ciphertext: &[u8; 256]) -> Result<Vec<u8>, Denied> {
        assert_eq!(
            label,
            lease_receipt()["envelope"]["label"]
                .as_str()
                .unwrap()
                .as_bytes()
        );
        assert_eq!(*ciphertext, [2; 256]);
        Ok(b"af".repeat(32))
    }

    fn open_grant(
        &self,
        label: &[u8],
        wrapped_key: &[u8; 256],
        iv: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Denied> {
        assert_eq!(
            label,
            grant_receipt()["envelope"]["label"]
                .as_str()
                .unwrap()
                .as_bytes()
        );
        assert_eq!(*wrapped_key, [3; 256]);
        assert_eq!(*iv, [4; 12]);
        assert_eq!(ciphertext, [6; 47]);
        Ok(self.0.as_bytes().to_vec())
    }
}

#[test]
fn accepts_only_a_signed_grant_and_uses_the_exact_native_challenge() {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let public = signer.verifying_key().to_bytes();
    let opener = Opener(token(claims(), &signer));
    let attempt = attempt();
    let prepare = attempt.prepare_input();
    let grant = attempt.grant_input();
    assert_eq!(prepare["recipient"]["n"], grant["recipient"]["n"]);
    assert_eq!(prepare["recipient"]["delivery"], "technician");
    assert!(grant["recipient"].get("delivery").is_none());
    let relay = attempt.accept_relay(lease_receipt(), NOW, &opener).unwrap();
    let connection = attempt
        .accept_grant(
            grant_receipt(),
            relay,
            NOW,
            TechnicianIdentity {
                issuer: ISSUER,
                issuer_key: &public,
                technician_id: TECHNICIAN,
                workstation: workstation(),
            },
            &opener,
        )
        .unwrap();
    assert_eq!(
        connection.native_key,
        SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes()
    );
    let challenge = "a".repeat(64);
    let (grant, proof) = connection
        .login
        .authentication(RECEIVER, &challenge)
        .unwrap();
    SigningKey::from_bytes(&[9; 32])
        .verifying_key()
        .verify(
            &proof_message(grant, &challenge, RECEIVER).unwrap(),
            &Signature::from_bytes(&proof),
        )
        .unwrap();
    assert_eq!(
        connection.relay.into_upgrade(NOW).unwrap(),
        (RELAY, "af".repeat(32), UNTIL)
    );
}

#[test]
fn denies_receipt_substitution_and_expired_or_wrongly_scoped_grants() {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let public = signer.verifying_key().to_bytes();
    let identity = || TechnicianIdentity {
        issuer: ISSUER,
        issuer_key: &public,
        technician_id: TECHNICIAN,
        workstation: workstation(),
    };
    for (field, value) in [
        ("relay_url", json!("wss://other.example.test/ws/relay")),
        ("mode", json!("ordinary")),
        ("expires_at", json!(NOW)),
        ("qualified", json!(true)),
        ("session_id", json!(GENERATION)),
        (
            "rendezvous_url",
            json!("wss://quick-support-api.midtowntg.com/ws/id"),
        ),
    ] {
        let mut changed = lease_receipt();
        changed[field] = value;
        assert!(attempt()
            .accept_relay(changed, NOW, &Opener(String::new()))
            .is_err());
    }
    for (field, value) in [
        ("session_id", json!(RECEIVER)),
        ("generation", json!(LEASE)),
        ("receiver_id", json!(SESSION)),
        ("sub", json!(RECEIVER)),
        ("workstation_key", json!(URL_SAFE_NO_PAD.encode([4; 32]))),
        ("exp", json!(1000)),
        ("iat", json!(960)),
        ("jti", json!(URL_SAFE_NO_PAD.encode([3; 32]))),
        ("native_key", Value::Null),
        ("native_key", json!(URL_SAFE_NO_PAD.encode([0; 32]))),
    ] {
        let mut changed = claims();
        changed[field] = value;
        let opener = Opener(token(changed, &signer));
        let attempt = attempt();
        let relay = attempt.accept_relay(lease_receipt(), NOW, &opener).unwrap();
        assert!(attempt
            .accept_grant(grant_receipt(), relay, NOW, identity(), &opener)
            .is_err());
    }
    let opener = Opener(String::new());
    let lease = attempt()
        .accept_relay(lease_receipt(), NOW, &opener)
        .unwrap();
    assert!(lease.remaining_ms(NOW - 1).is_err());
    assert!(lease.into_upgrade(UNTIL).is_err());

    let opener = Opener(token(claims(), &SigningKey::from_bytes(&[8; 32])));
    let attempt = attempt();
    let relay = attempt.accept_relay(lease_receipt(), NOW, &opener).unwrap();
    assert!(attempt
        .accept_grant(grant_receipt(), relay, NOW, identity(), &opener)
        .is_err());
}
