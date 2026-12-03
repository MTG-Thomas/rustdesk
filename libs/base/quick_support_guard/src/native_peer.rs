//! Ephemeral native signing identity delivered only by the verified parent.

use crate::{key, Denied};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    io::Read,
    sync::atomic::{compiler_fence, Ordering},
};

const PREFACE: [u8; 4] = *b"QSP1";

pub struct PeerSigner(SigningKey);

impl PeerSigner {
    /// Read once on the mutually authenticated launcher control pipe before
    /// bootstrap. Match the key pinned in this receiver's signed launch.
    pub fn read(parent: &mut impl Read, expected_key: &[u8; 32]) -> Result<Self, Denied> {
        key(expected_key)?;
        let mut prefix = [0u8; 4];
        parent.read_exact(&mut prefix).map_err(|_| Denied)?;
        if prefix != PREFACE {
            return Err(Denied);
        }
        let mut seed = [0u8; 32];
        let signer = parent
            .read_exact(&mut seed)
            .map(|()| SigningKey::from_bytes(&seed));
        for byte in &mut seed {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
        let signer = signer.map_err(|_| Denied)?;
        if signer.verifying_key().to_bytes() != *expected_key {
            return Err(Denied);
        }
        Ok(Self(signer))
    }

    /// The native RustDesk signed-message format is signature followed by protobuf.
    pub fn sign_offer(&self, offer: &[u8]) -> Vec<u8> {
        let mut signed = self.0.sign(offer).to_bytes().to_vec();
        signed.extend_from_slice(offer);
        signed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signature;

    #[test]
    fn handoff_consumes_only_the_matching_ephemeral_seed() {
        let expected = SigningKey::from_bytes(&[8; 32]).verifying_key();
        let mut handoff = PREFACE.to_vec();
        handoff.extend_from_slice(&[8; 32]);
        for length in [0, 3, 35] {
            assert!(PeerSigner::read(&mut &handoff[..length], &expected.to_bytes()).is_err());
        }
        assert!(PeerSigner::read(
            &mut handoff.as_slice(),
            &SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes(),
        )
        .is_err());
        handoff.extend_from_slice(b"control");
        let mut reader = handoff.as_slice();
        let signer = PeerSigner::read(&mut reader, &expected.to_bytes()).unwrap();
        assert_eq!(reader, b"control");
        let signed = signer.sign_offer(b"native offer");
        let (signature, offer) = signed.split_at(64);
        let signature = Signature::from_slice(signature).unwrap();
        assert_eq!(offer, b"native offer");
        expected.verify_strict(offer, &signature).unwrap();
        assert!(expected.verify_strict(b"wrong offer", &signature).is_err());
    }
}
