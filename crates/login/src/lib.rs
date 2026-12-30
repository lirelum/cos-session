#![cfg_attr(not(test), no_std)]
//! The account table: a name, a volume and a password-encrypted key per user.

use session_crypto::{
    Block, Cost, KEY_LEN, Key, NONCE_LEN, Rejected, SALT_LEN, TAG_LEN, password_key, seal, unseal,
};
use session_proto::layout::MAX_USERS;

pub const MAX_NAME: usize = 31;
const MAGIC: [u8; 8] = *b"COSACCT1";
const HEADER_LEN: usize = 16;
const ENTRY_LEN: usize = 136;
/// Bytes of an entry that the encrypted key vouches for: all but the key itself.
const PUBLIC_LEN: usize = 64;
const NONCE_AT: usize = PUBLIC_LEN;
const TAG_AT: usize = NONCE_AT + NONCE_LEN;
const KEY_AT: usize = TAG_AT + TAG_LEN;
const _: () = assert!(KEY_AT + KEY_LEN == ENTRY_LEN);
pub const TABLE_LEN: usize = HEADER_LEN + MAX_USERS as usize * ENTRY_LEN;

/// Random values for one new password. They must never be reused.
pub struct Fresh {
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Account {
    name: [u8; MAX_NAME],
    name_len: u8,
    pub volume: u32,
    cost: Cost,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    tag: [u8; TAG_LEN],
    sealed_key: [u8; KEY_LEN],
}

pub fn valid_name(name: &[u8]) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name[0].is_ascii_lowercase()
        && name
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

impl Account {
    /// Protect `key` with `password`. `None` if the name is not allowed.
    pub fn new(
        name: &[u8],
        volume: u32,
        password: &[u8],
        key: &Key,
        fresh: Fresh,
        cost: Cost,
        memory: &mut [Block],
    ) -> Option<Self> {
        if !valid_name(name) {
            return None;
        }
        let mut account = Self {
            name: [0; MAX_NAME],
            name_len: name.len() as u8,
            volume,
            cost,
            salt: fresh.salt,
            nonce: fresh.nonce,
            tag: [0; TAG_LEN],
            sealed_key: key.0,
        };
        account.name[..name.len()].copy_from_slice(name);
        let password_key = password_key(password, &account.salt, cost, memory).ok()?;
        let context = account.context();
        account.tag = seal(
            &password_key,
            &account.nonce,
            &context,
            &mut account.sealed_key,
        )
        .ok()?;
        Some(account)
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    /// Recover the user's key. A wrong password and a damaged entry look alike.
    pub fn unlock(&self, password: &[u8], memory: &mut [Block]) -> Result<Key, Rejected> {
        let password_key = password_key(password, &self.salt, self.cost, memory)?;
        let mut key = Key(self.sealed_key);
        unseal(
            &password_key,
            &self.nonce,
            &self.context(),
            &mut key.0,
            &self.tag,
        )?;
        Ok(key)
    }

    fn context(&self) -> [u8; PUBLIC_LEN] {
        let mut out = [0; PUBLIC_LEN];
        out[0] = self.name_len;
        out[1..32].copy_from_slice(&self.name);
        out[32..36].copy_from_slice(&self.volume.to_le_bytes());
        out[36..40].copy_from_slice(&self.cost.memory_kib.to_le_bytes());
        out[40..44].copy_from_slice(&self.cost.passes.to_le_bytes());
        out[48..64].copy_from_slice(&self.salt);
        out
    }

    fn encode(&self, out: &mut [u8]) {
        out[..PUBLIC_LEN].copy_from_slice(&self.context());
        out[NONCE_AT..TAG_AT].copy_from_slice(&self.nonce);
        out[TAG_AT..KEY_AT].copy_from_slice(&self.tag);
        out[KEY_AT..].copy_from_slice(&self.sealed_key);
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let account = Self {
            name_len: bytes[0],
            name: bytes[1..32].try_into().ok()?,
            volume: word(32),
            cost: Cost {
                memory_kib: word(36),
                passes: word(40),
            },
            salt: bytes[48..64].try_into().ok()?,
            nonce: bytes[NONCE_AT..TAG_AT].try_into().ok()?,
            tag: bytes[TAG_AT..KEY_AT].try_into().ok()?,
            sealed_key: bytes[KEY_AT..ENTRY_LEN].try_into().ok()?,
        };
        (account.name_len as usize <= MAX_NAME
            && valid_name(account.name())
            && (1..=MAX_USERS).contains(&account.volume))
        .then_some(account)
    }
}

/// Accounts in the order they were created. The first may add the others.
#[derive(Default)]
pub struct Accounts {
    list: [Option<Account>; MAX_USERS as usize],
}

impl Accounts {
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &Account> {
        self.list.iter().flatten()
    }

    pub fn find(&self, name: &[u8]) -> Option<usize> {
        self.iter().position(|a| a.name() == name)
    }

    pub fn get(&self, index: usize) -> Option<&Account> {
        self.iter().nth(index)
    }

    /// Volume for the next account, or `None` if there is no room.
    pub fn next_volume(&self) -> Option<u32> {
        let next = self.len() as u32 + 1;
        (next <= MAX_USERS).then_some(next)
    }

    /// Add an account, or replace the one with the same name.
    pub fn put(&mut self, account: Account) -> bool {
        let index = self.find(account.name()).unwrap_or(self.len());
        self.list
            .get_mut(index)
            .map(|slot| *slot = Some(account))
            .is_some()
    }

    pub fn encode(&self, out: &mut [u8; TABLE_LEN]) {
        out.fill(0);
        out[..8].copy_from_slice(&MAGIC);
        out[8..12].copy_from_slice(&(self.len() as u32).to_le_bytes());
        for (account, out) in self.iter().zip(out[HEADER_LEN..].chunks_mut(ENTRY_LEN)) {
            account.encode(out);
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != TABLE_LEN || bytes[..8] != MAGIC {
            return None;
        }
        let len = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        if len > MAX_USERS {
            return None;
        }
        let mut accounts = Self::default();
        let entries = bytes[HEADER_LEN..].chunks(ENTRY_LEN);
        for (index, entry) in entries.take(len as usize).enumerate() {
            let account = Account::decode(entry)?;
            // Two accounts must never share a name or a volume.
            if account.volume as usize != index + 1 || accounts.find(account.name()).is_some() {
                return None;
            }
            accounts.put(account);
        }
        Some(accounts)
    }
}

/// Wait before the next attempt, after `failures` wrong passwords in a row.
pub fn delay_us(failures: u32) -> u64 {
    match failures {
        0 => 0,
        n => 1_000_000 * (1u64 << (n - 1).min(5)).min(30),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COST: Cost = Cost {
        memory_kib: 64,
        passes: 1,
    };

    fn memory() -> Vec<Block> {
        vec![Block::new(); 64]
    }

    fn account(name: &[u8], volume: u32, password: &[u8]) -> Account {
        let fresh = Fresh {
            salt: [volume as u8; SALT_LEN],
            nonce: [volume as u8; NONCE_LEN],
        };
        let key = Key([volume as u8; KEY_LEN]);
        Account::new(name, volume, password, &key, fresh, COST, &mut memory()).unwrap()
    }

    fn table() -> [u8; TABLE_LEN] {
        let mut accounts = Accounts::default();
        assert!(accounts.put(account(b"alice", 1, b"one")));
        assert!(accounts.put(account(b"bob", 2, b"two")));
        let mut bytes = [0; TABLE_LEN];
        accounts.encode(&mut bytes);
        bytes
    }

    #[test]
    fn round_trip_and_passwords() {
        let accounts = Accounts::decode(&table()).unwrap();
        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts.next_volume(), Some(3));
        let bob = accounts.get(accounts.find(b"bob").unwrap()).unwrap();
        assert_eq!(bob.unlock(b"two", &mut memory()).unwrap().0, [2; 32]);
        assert!(bob.unlock(b"one", &mut memory()).is_err());
        assert!(accounts.find(b"carol").is_none());
    }

    #[test]
    fn every_byte_of_an_entry_is_protected() {
        let good = table();
        for i in HEADER_LEN..HEADER_LEN + ENTRY_LEN {
            let mut bad = good;
            bad[i] ^= 1;
            let unlocked = Accounts::decode(&bad).is_some_and(|accounts| {
                let first = accounts.get(0).unwrap();
                first.unlock(b"one", &mut memory()).is_ok()
            });
            // Bytes 44..48 are unused.
            let unused = (HEADER_LEN + 44..HEADER_LEN + 48).contains(&i);
            assert_eq!(unlocked, unused, "byte {i}");
        }
    }

    #[test]
    fn refuses_shared_names_and_volumes() {
        let good = table();
        let second = HEADER_LEN + ENTRY_LEN;
        let mut bad = good;
        bad[second + 32] = 1;
        assert!(Accounts::decode(&bad).is_none());
        let mut bad = good;
        bad.copy_within(HEADER_LEN..HEADER_LEN + 32, second);
        assert!(Accounts::decode(&bad).is_none());
        let mut bad = good;
        bad[8] = 9;
        assert!(Accounts::decode(&bad).is_none());
    }

    #[test]
    fn table_fills_up() {
        let mut accounts = Accounts::default();
        for volume in 1..=MAX_USERS {
            assert_eq!(accounts.next_volume(), Some(volume));
            let name = [b'a' + volume as u8];
            assert!(accounts.put(account(&name, volume, b"p")));
        }
        assert_eq!(accounts.next_volume(), None);
        assert!(!accounts.put(account(b"extra", 1, b"p")));
        assert!(accounts.put(account(b"b", 1, b"changed")));
    }

    #[test]
    fn names_and_delays() {
        assert!(valid_name(b"alice-2"));
        for bad in [&b""[..], b"Alice", b"1a", b"a b", b"a\n", &[b'a'; 32]] {
            assert!(!valid_name(bad));
        }
        assert_eq!(
            [0, 1, 2, 3, 5, 6, 99].map(|n| delay_us(n) / 1_000_000),
            [0, 1, 2, 4, 16, 30, 30]
        );
    }
}
