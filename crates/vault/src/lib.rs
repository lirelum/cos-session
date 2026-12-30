#![cfg_attr(not(test), no_std)]
//! A user's files, packed into one block of memory, and its encrypted form.
//!
//! The archive is a run of entries, each a name length, the name, a data length
//! and the data. A zero name length ends it, and the rest is zero. Encryption
//! covers all of it, so the disk shows neither names nor sizes.

use session_crypto::{KEY_LEN, Key, NONCE_LEN, Rejected, TAG_LEN, seal, unseal};

pub const ARCHIVE_LEN: usize = 1024 * 1024;
const MAGIC: [u8; 8] = *b"COSVLT01";
const CONTEXT_LEN: usize = 12;
const NONCE_AT: usize = 16;
const TAG_AT: usize = NONCE_AT + NONCE_LEN;
const DATA_AT: usize = 64;
const _: () = assert!(TAG_AT + TAG_LEN <= DATA_AT && KEY_LEN == 32);
/// Length of an encrypted archive of `len` bytes.
pub const fn sealed_len(len: usize) -> usize {
    DATA_AT + len
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    BadName,
    NotFound,
    Full,
    Corrupt,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a [u8],
    pub data: &'a [u8],
    start: usize,
    end: usize,
}

pub struct Entries<'a> {
    archive: &'a [u8],
    at: usize,
}

impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        let start = self.at;
        let rest = &self.archive[start..];
        let (&name_len, rest) = rest.split_first()?;
        if name_len == 0 {
            return None;
        }
        let (name, rest) = rest.split_at_checked(name_len as usize)?;
        let (data_len, rest) = rest.split_first_chunk::<4>()?;
        let data = rest.get(..u32::from_le_bytes(*data_len) as usize)?;
        self.at += 1 + name.len() + 4 + data.len();
        Some(Entry {
            name,
            data,
            start,
            end: self.at,
        })
    }
}

pub fn entries(archive: &[u8]) -> Entries<'_> {
    Entries { archive, at: 0 }
}

pub fn find<'a>(archive: &'a [u8], name: &[u8]) -> Option<Entry<'a>> {
    entries(archive).find(|e| e.name == name)
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= session_proto::MAX_FILE_NAME
        && name.iter().all(|&b| b > b' ' && b != 0x7f && b != b'/')
}

/// Copy everything except `name` to the front of `to`, and return its length.
fn copy_without(from: &[u8], name: &[u8], to: &mut [u8]) -> usize {
    let mut len = 0;
    for entry in entries(from).filter(|e| e.name != name) {
        let bytes = &from[entry.start..entry.end];
        to[len..len + bytes.len()].copy_from_slice(bytes);
        len += bytes.len();
    }
    len
}

/// A new version of an archive in which one file is being written.
#[derive(Copy, Clone)]
pub struct Draft {
    len_at: usize,
    end: usize,
}

impl Draft {
    /// Start replacing `name`. `next` has the same length as `current`.
    pub fn begin(current: &[u8], next: &mut [u8], name: &[u8]) -> Result<Self, Error> {
        if !valid_name(name) {
            return Err(Error::BadName);
        }
        let start = copy_without(current, name, next);
        let len_at = start + 1 + name.len();
        // Leave room for the end marker.
        if len_at + 4 >= next.len() {
            return Err(Error::Full);
        }
        next[start] = name.len() as u8;
        next[start + 1..len_at].copy_from_slice(name);
        Ok(Self {
            len_at,
            end: len_at + 4,
        })
    }

    /// Add all of `data` to the file, or nothing if it does not fit.
    pub fn append(&mut self, next: &mut [u8], data: &[u8]) -> Result<(), Error> {
        let end = self.end + data.len();
        if end >= next.len() {
            return Err(Error::Full);
        }
        next[self.end..end].copy_from_slice(data);
        self.end = end;
        Ok(())
    }

    pub fn finish(self, next: &mut [u8]) {
        let len = (self.end - self.len_at - 4) as u32;
        next[self.len_at..self.len_at + 4].copy_from_slice(&len.to_le_bytes());
        next[self.end..].fill(0);
    }
}

/// Build `next` from `current` without `name`.
pub fn remove(current: &[u8], next: &mut [u8], name: &[u8]) -> Result<(), Error> {
    find(current, name).ok_or(Error::NotFound)?;
    let len = copy_without(current, name, next);
    next[len..].fill(0);
    Ok(())
}

fn context(volume: u32) -> [u8; CONTEXT_LEN] {
    let mut out = [0; CONTEXT_LEN];
    out[..8].copy_from_slice(&MAGIC);
    out[8..].copy_from_slice(&volume.to_le_bytes());
    out
}

/// Encrypt `archive` into `out`, whose length is `sealed_len(archive.len())`.
/// The volume number is authenticated, so volumes cannot be swapped.
pub fn encrypt(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    volume: u32,
    archive: &[u8],
    out: &mut [u8],
) -> Result<(), Rejected> {
    let (header, data) = out.split_at_mut(DATA_AT);
    header.fill(0);
    header[..CONTEXT_LEN].copy_from_slice(&context(volume));
    header[NONCE_AT..TAG_AT].copy_from_slice(nonce);
    data.copy_from_slice(archive);
    let tag = seal(key, nonce, &context(volume), data)?;
    header[TAG_AT..TAG_AT + TAG_LEN].copy_from_slice(&tag);
    Ok(())
}

/// Check and decrypt `sealed` into `archive`.
pub fn decrypt(key: &Key, volume: u32, sealed: &[u8], archive: &mut [u8]) -> Result<(), Error> {
    if sealed.len() != sealed_len(archive.len()) || sealed[..CONTEXT_LEN] != context(volume) {
        return Err(Error::Corrupt);
    }
    let nonce = sealed[NONCE_AT..TAG_AT].try_into().unwrap();
    let tag = sealed[TAG_AT..TAG_AT + TAG_LEN].try_into().unwrap();
    archive.copy_from_slice(&sealed[DATA_AT..]);
    unseal(key, nonce, &context(volume), archive, tag).map_err(|_| Error::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(archive: &mut Vec<u8>, name: &[u8], data: &[u8]) -> Result<(), Error> {
        let mut next = vec![0xaa; archive.len()];
        let mut draft = Draft::begin(archive, &mut next, name)?;
        for chunk in data.chunks(3) {
            draft.append(&mut next, chunk)?;
        }
        draft.finish(&mut next);
        *archive = next;
        Ok(())
    }

    fn names(archive: &[u8]) -> Vec<&[u8]> {
        entries(archive).map(|e| e.name).collect()
    }

    #[test]
    fn writes_replaces_and_removes() {
        let mut a = vec![0; 256];
        write(&mut a, b"one", b"first").unwrap();
        write(&mut a, b"two", b"").unwrap();
        write(&mut a, b"one", b"second version").unwrap();
        assert_eq!(names(&a), [b"two", b"one"]);
        assert_eq!(find(&a, b"one").unwrap().data, b"second version");
        assert_eq!(find(&a, b"two").unwrap().data, b"");
        let mut next = vec![0xaa; 256];
        assert_eq!(remove(&a, &mut next, b"none"), Err(Error::NotFound));
        remove(&a, &mut next, b"two").unwrap();
        assert_eq!(names(&next), [b"one"]);
        assert!(!next.contains(&0xaa));
    }

    #[test]
    fn refuses_bad_names_and_overflow() {
        let mut a = vec![0; 64];
        for name in [&b""[..], b"a b", b"a/b", b"a\n", &[b'x'; 65]] {
            assert_eq!(write(&mut a, name, b""), Err(Error::BadName));
        }
        assert_eq!(write(&mut a, b"f", &[1; 58]), Err(Error::Full));
        write(&mut a, b"f", &[1; 57]).unwrap();
        assert_eq!(write(&mut a, b"g", b""), Err(Error::Full));
        assert_eq!(find(&a, b"f").unwrap().data, [1; 57]);
    }

    #[test]
    fn damaged_archives_do_not_panic() {
        let mut a = vec![0; 64];
        write(&mut a, b"file", b"data").unwrap();
        for i in 0..a.len() {
            for v in [0, 1, 0x7f, 0xff] {
                let mut bad = a.clone();
                bad[i] = v;
                entries(&bad).count();
                entries(&bad[..i]).count();
            }
        }
    }

    #[test]
    fn encryption_round_trip_and_tampering() {
        let key = Key([5; KEY_LEN]);
        let mut a = vec![0; 128];
        write(&mut a, b"diary", b"private words").unwrap();
        let mut sealed = vec![0; sealed_len(a.len())];
        encrypt(&key, &[9; NONCE_LEN], 3, &a, &mut sealed).unwrap();
        for secret in [&b"diary"[..], b"private"] {
            assert!(!sealed.windows(secret.len()).any(|w| w == secret));
        }
        let mut out = vec![0; a.len()];
        decrypt(&key, 3, &sealed, &mut out).unwrap();
        assert_eq!(out, a);
        assert_eq!(decrypt(&key, 4, &sealed, &mut out), Err(Error::Corrupt));
        assert_eq!(
            decrypt(&Key([6; 32]), 3, &sealed, &mut out),
            Err(Error::Corrupt)
        );
        // Bytes 12..16 and 56..64 are unused padding.
        for i in (0..12).chain(16..56).chain(64..sealed.len()) {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(decrypt(&key, 3, &bad, &mut out), Err(Error::Corrupt), "{i}");
        }
    }
}
