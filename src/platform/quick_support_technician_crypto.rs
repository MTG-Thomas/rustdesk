//! Non-persistent Windows recipient key for paired technician receipts.

use quick_support_guard::{technician::TechnicianOpener, Denied};
use std::{ffi::c_void, mem::size_of};
use windows::{
    core::PCWSTR,
    Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDestroyKey, BCryptExportKey,
        BCryptFinalizeKeyPair, BCryptGenRandom, BCryptGenerateKeyPair, BCryptGenerateSymmetricKey,
        BCryptOpenAlgorithmProvider, BCryptSetProperty, BCRYPT_AES_ALGORITHM, BCRYPT_ALG_HANDLE,
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        BCRYPT_CHAINING_MODE, BCRYPT_FLAGS, BCRYPT_HANDLE, BCRYPT_KEY_HANDLE,
        BCRYPT_OAEP_PADDING_INFO, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_PAD_OAEP,
        BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSAPUBLIC_MAGIC, BCRYPT_RSA_ALGORITHM,
        BCRYPT_SHA256_ALGORITHM, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    },
};

struct Algorithm(BCRYPT_ALG_HANDLE);

impl Algorithm {
    fn open(name: PCWSTR) -> Result<Self, Denied> {
        let mut provider = Self(BCRYPT_ALG_HANDLE::default());
        unsafe {
            BCryptOpenAlgorithmProvider(
                &mut provider.0,
                name,
                PCWSTR::null(),
                BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
            )
        }
        .ok()
        .map_err(|_| Denied)?;
        Ok(provider)
    }
}

impl Drop for Algorithm {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
        }
    }
}

struct Key(BCRYPT_KEY_HANDLE);

impl Drop for Key {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { BCryptDestroyKey(self.0) };
        }
    }
}

pub(crate) struct Recipient {
    // Destroy the key before closing its provider.
    key: Key,
    _provider: Algorithm,
}

impl Recipient {
    pub(crate) fn generate() -> Result<Self, Denied> {
        let provider = Algorithm::open(BCRYPT_RSA_ALGORITHM)?;
        let mut key = Key(BCRYPT_KEY_HANDLE::default());
        unsafe { BCryptGenerateKeyPair(provider.0, &mut key.0, 2048, 0) }
            .ok()
            .map_err(|_| Denied)?;
        unsafe { BCryptFinalizeKeyPair(key.0, 0) }
            .ok()
            .map_err(|_| Denied)?;
        Ok(Self {
            key,
            _provider: provider,
        })
    }

    pub(crate) fn modulus(&self) -> Result<[u8; 256], Denied> {
        let mut blob = [0u8; 24 + 3 + 256];
        let mut written = 0;
        unsafe {
            BCryptExportKey(
                self.key.0,
                None,
                BCRYPT_RSAPUBLIC_BLOB,
                Some(&mut blob),
                &mut written,
                0,
            )
        }
        .ok()
        .map_err(|_| Denied)?;
        let header = [BCRYPT_RSAPUBLIC_MAGIC.0, 2048, 3, 256, 0, 0];
        if written as usize != blob.len()
            || !blob[..24]
                .chunks_exact(4)
                .zip(header)
                .all(|(word, expected)| word == expected.to_le_bytes())
            || blob[24..27] != [1, 0, 1]
        {
            return Err(Denied);
        }
        blob[27..].try_into().map_err(|_| Denied)
    }
}

pub(crate) fn nonce() -> Result<[u8; 32], Denied> {
    let mut bytes = [0; 32];
    unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .map_err(|_| Denied)?;
    Ok(bytes)
}

fn aes_gcm(provider: &Algorithm, content_key: &[u8]) -> Result<Key, Denied> {
    if content_key.len() != 32 {
        return Err(Denied);
    }
    let mode: Vec<u8> = "ChainingModeGCM\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    unsafe { BCryptSetProperty(BCRYPT_HANDLE(provider.0 .0), BCRYPT_CHAINING_MODE, &mode, 0) }
        .ok()
        .map_err(|_| Denied)?;
    let mut key = Key(BCRYPT_KEY_HANDLE::default());
    unsafe { BCryptGenerateSymmetricKey(provider.0, &mut key.0, None, content_key, 0) }
        .ok()
        .map_err(|_| Denied)?;
    Ok(key)
}

impl TechnicianOpener for Recipient {
    fn open_oaep(&self, label: &[u8], ciphertext: &[u8; 256]) -> Result<Vec<u8>, Denied> {
        let mut label = label.to_vec();
        let padding = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            pbLabel: label.as_mut_ptr(),
            cbLabel: label.len().try_into().map_err(|_| Denied)?,
        };
        let mut plaintext = vec![0u8; 256];
        let mut written = 0;
        unsafe {
            BCryptDecrypt(
                self.key.0,
                Some(ciphertext),
                Some((&padding as *const BCRYPT_OAEP_PADDING_INFO).cast::<c_void>()),
                None,
                Some(&mut plaintext),
                &mut written,
                BCRYPT_PAD_OAEP,
            )
        }
        .ok()
        .map_err(|_| Denied)?;
        plaintext.truncate(written as usize);
        Ok(plaintext)
    }

    fn open_grant(
        &self,
        label: &[u8],
        wrapped_key: &[u8; 256],
        iv: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Denied> {
        let provider = Algorithm::open(BCRYPT_AES_ALGORITHM)?;
        let mut raw_key = self.open_oaep(label, wrapped_key)?;
        let key = aes_gcm(&provider, &raw_key);
        for byte in &mut raw_key {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        let key = key?;
        let tag_at = ciphertext.len().checked_sub(16).ok_or(Denied)?;
        let (ciphertext, tag) = ciphertext.split_at(tag_at);
        let mut tag: [u8; 16] = tag.try_into().map_err(|_| Denied)?;
        let mut label = label.to_vec();
        let mut iv = *iv;
        let info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            pbNonce: iv.as_mut_ptr(),
            cbNonce: iv.len() as u32,
            pbAuthData: label.as_mut_ptr(),
            cbAuthData: label.len().try_into().map_err(|_| Denied)?,
            pbTag: tag.as_mut_ptr(),
            cbTag: tag.len() as u32,
            ..Default::default()
        };
        let mut plaintext = vec![0; ciphertext.len()];
        let mut written = 0;
        unsafe {
            BCryptDecrypt(
                key.0,
                Some(ciphertext),
                Some((&info as *const BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO).cast::<c_void>()),
                None,
                Some(&mut plaintext),
                &mut written,
                BCRYPT_FLAGS(0),
            )
        }
        .ok()
        .map_err(|_| Denied)?;
        if written as usize != plaintext.len() {
            return Err(Denied);
        }
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Security::Cryptography::BCryptEncrypt;

    #[test]
    fn windows_cng_opens_the_webcrypto_grant_and_rejects_substitution() {
        let recipient = Recipient::generate().unwrap();
        assert_eq!(recipient.modulus().unwrap().len(), 256);
        assert_ne!(nonce().unwrap(), nonce().unwrap());

        let mut label = b"synthetic receipt label".to_vec();
        let pad = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            pbLabel: label.as_mut_ptr(),
            cbLabel: label.len() as u32,
        };
        let mut wrapped = [0; 256];
        let mut written = 0;
        unsafe {
            BCryptEncrypt(
                recipient.key.0,
                Some(&[3; 32]),
                Some((&pad as *const BCRYPT_OAEP_PADDING_INFO).cast::<c_void>()),
                None,
                Some(&mut wrapped),
                &mut written,
                BCRYPT_PAD_OAEP,
            )
        }
        .ok()
        .unwrap();
        assert_eq!(written, 256);
        assert_eq!(recipient.open_oaep(&label, &wrapped).unwrap(), [3; 32]);
        // WebCrypto AES-GCM using key [3;32], nonce [4;12] and the label above.
        let mut sealed = [
            0x33, 0x5e, 0x7d, 0xb9, 0xc5, 0xfb, 0x73, 0x77, 0xfa, 0x34, 0xe7, 0x2c, 0x10, 0x3a,
            0x4d, 0x7d, 0xf3, 0x5d, 0x4f, 0x0a, 0xdd, 0x48, 0x50, 0x77, 0x81, 0xfa, 0x74, 0x51,
            0x5c, 0xd2, 0xaa,
        ];
        assert_eq!(
            recipient
                .open_grant(&label, &wrapped, &[4; 12], &sealed)
                .unwrap(),
            b"synthetic grant"
        );
        assert!(recipient
            .open_grant(b"wrong label", &wrapped, &[4; 12], &sealed)
            .is_err());
        assert!(Recipient::generate()
            .unwrap()
            .open_oaep(&label, &wrapped)
            .is_err());
        sealed[30] ^= 1;
        assert!(recipient
            .open_grant(&label, &wrapped, &[4; 12], &sealed)
            .is_err());
    }
}
