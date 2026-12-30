#![cfg_attr(not(test), no_std)]
//! Password keys (Argon2id) and authenticated encryption (XChaCha20-Poly1305).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};

pub use argon2::Block;
pub use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// A secret key, erased when dropped.
pub struct Key(pub [u8; KEY_LEN]);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The decryption key or the data is wrong. There is no way to tell which.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rejected;

/// Cost of deriving a key from a password.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub passes: u32,
}

impl Cost {
    /// One of the settings that OWASP recommends for Argon2id.
    pub const DEFAULT: Self = Self {
        memory_kib: 9216,
        passes: 4,
    };
    const MAX_PASSES: u32 = 16;
}

/// Derive a key, using `memory` as scratch space. The caller erases it.
pub fn password_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    cost: Cost,
    memory: &mut [Block],
) -> Result<Key, Rejected> {
    if cost.passes > Cost::MAX_PASSES || cost.memory_kib as usize > memory.len() {
        return Err(Rejected);
    }
    let params = Params::new(cost.memory_kib, cost.passes, 1, Some(KEY_LEN));
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        params.map_err(|_| Rejected)?,
    );
    let mut key = Key([0; KEY_LEN]);
    argon
        .hash_password_into_with_memory(password, salt, &mut key.0, memory)
        .map_err(|_| Rejected)?;
    Ok(key)
}

/// Encrypt `data` in place. Never use the same nonce twice with one key.
pub fn seal(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    context: &[u8],
    data: &mut [u8],
) -> Result<[u8; TAG_LEN], Rejected> {
    XChaCha20Poly1305::new(&key.0.into())
        .encrypt_in_place_detached(XNonce::from_slice(nonce), context, data)
        .map(Into::into)
        .map_err(|_| Rejected)
}

/// Check and decrypt `data` in place. It is unchanged if the check fails.
pub fn unseal(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    context: &[u8],
    data: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Rejected> {
    XChaCha20Poly1305::new(&key.0.into())
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            context,
            data,
            Tag::from_slice(tag),
        )
        .map_err(|_| Rejected)
}

/// Published vectors, checked on the host by the tests and at every login start
/// on the target, whose code and compiler settings differ.
pub fn self_test(memory: &mut [Block]) -> bool {
    argon2_vector(memory) && xchacha_vector()
}

/// From the reference implementation's `src/test.c`: version 0x13, id, t=2, m=2^8, p=1.
fn argon2_vector(memory: &mut [Block]) -> bool {
    const EXPECTED: [u8; 32] = [
        0x9d, 0xfe, 0xb9, 0x10, 0xe8, 0x0b, 0xad, 0x03, 0x11, 0xfe, 0xe2, 0x0f, 0x9c, 0x0e, 0x2b,
        0x12, 0xc1, 0x79, 0x87, 0xb4, 0xca, 0xc9, 0x0c, 0x2e, 0xf5, 0x4d, 0x5b, 0x30, 0x21, 0xc6,
        0x8b, 0xfe,
    ];
    let Ok(params) = Params::new(256, 2, 1, Some(32)) else {
        return false;
    };
    let mut out = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(b"password", b"somesalt", &mut out, memory)
        .is_ok()
        && out == EXPECTED
}

/// From draft-irtf-cfrg-xchacha-03, appendix A.3.1.
fn xchacha_vector() -> bool {
    const PLAIN: &[u8; 114] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    const CIPHER_START: [u8; 16] = [
        0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0, 0xe9,
        0x39,
    ];
    const TAG: [u8; 16] = [
        0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a, 0xcf,
        0x49,
    ];
    let key = Key(core::array::from_fn(|i| 0x80 + i as u8));
    let nonce = core::array::from_fn(|i| 0x40 + i as u8);
    let mut data = *PLAIN;
    let Ok(tag) = seal(&key, &nonce, &AAD, &mut data) else {
        return false;
    };
    tag == TAG
        && data[..16] == CIPHER_START
        && unseal(&key, &nonce, &AAD, &mut data, &tag).is_ok()
        && data == *PLAIN
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory() -> Vec<Block> {
        vec![Block::new(); 256]
    }

    #[test]
    fn published_vectors() {
        assert!(argon2_vector(&mut memory()));
        assert!(xchacha_vector());
    }

    #[test]
    fn rejects_wrong_password_key_context_and_data() {
        let cost = Cost {
            memory_kib: 256,
            passes: 1,
        };
        let salt = [1; SALT_LEN];
        let good = password_key(b"right", &salt, cost, &mut memory()).unwrap();
        let bad = password_key(b"wrong", &salt, cost, &mut memory()).unwrap();
        let nonce = [2; NONCE_LEN];
        let mut data = *b"secret";
        let tag = seal(&good, &nonce, b"alice", &mut data).unwrap();
        let sealed = data;
        assert_eq!(
            unseal(&bad, &nonce, b"alice", &mut data, &tag),
            Err(Rejected)
        );
        assert_eq!(
            unseal(&good, &nonce, b"bob", &mut data, &tag),
            Err(Rejected)
        );
        data[0] ^= 1;
        assert_eq!(
            unseal(&good, &nonce, b"alice", &mut data, &tag),
            Err(Rejected)
        );
        data = sealed;
        unseal(&good, &nonce, b"alice", &mut data, &tag).unwrap();
        assert_eq!(&data, b"secret");
    }

    #[test]
    fn refuses_costs_that_do_not_fit() {
        let too_big = Cost {
            memory_kib: 257,
            passes: 1,
        };
        assert!(password_key(b"p", &[0; 16], too_big, &mut memory()).is_err());
        let too_slow = Cost {
            memory_kib: 64,
            passes: 17,
        };
        assert!(password_key(b"p", &[0; 16], too_slow, &mut memory()).is_err());
    }
}
