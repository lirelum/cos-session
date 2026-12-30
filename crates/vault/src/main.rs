#![no_std]
#![no_main]

//! Holds one user's key and files while they are logged in. Files leave as named
//! streams, and only an encrypted archive reaches the store. The key never
//! leaves, and login destroys the vault at logout.

use cos_sdk::{
    BYTE_SINK_SCHEMA_HASH, BYTE_SOURCE_SCHEMA_HASH, BufferClient, ByteSink, ByteSource, CAP_NONE,
    CapHandle, IpcError, MemoryFacetClient, RandomSourceClient, RecordLoadClient,
    RecordReplaceClient, buffer_map, buffer_unmap, dispatch_byte_sink, dispatch_byte_source,
};
use cos_std::object::{InterfaceDesc, mint_role, serve};
use cos_std::{Cap, TypedClient};
use session_crypto::{KEY_LEN, Key, NONCE_LEN, Zeroize};
use session_proto::{
    FILES_SCHEMA_HASH, Files, VAULT_ADMIN_SCHEMA_HASH, VaultAdmin, dispatch_files,
    dispatch_vault_admin,
};
use vault::{ARCHIVE_LEN, Draft, Error, decrypt, encrypt, entries, find, remove, sealed_len};

/// Streams are numbered, and only the newest of each kind works.
const STREAMS: u64 = 1 << 32;
const SOURCE: usize = 2;
const SINK: usize = 3;
static INTERFACES: [InterfaceDesc; 4] = [
    InterfaceDesc {
        schema: VAULT_ADMIN_SCHEMA_HASH,
        roles: 1,
        grant: true,
    },
    InterfaceDesc {
        schema: FILES_SCHEMA_HASH,
        roles: 1,
        grant: false,
    },
    InterfaceDesc {
        schema: BYTE_SOURCE_SCHEMA_HASH,
        roles: STREAMS,
        grant: false,
    },
    InterfaceDesc {
        schema: BYTE_SINK_SCHEMA_HASH,
        roles: STREAMS,
        grant: false,
    },
];

fn ipc(e: Error) -> IpcError {
    match e {
        Error::BadName => IpcError::InvalidArg,
        Error::NotFound => IpcError::NotFound,
        Error::Full => IpcError::OutOfMemory,
        Error::Corrupt => IpcError::PermissionDenied,
    }
}

/// A mapped buffer that lasts as long as the vault.
struct Region {
    cap: CapHandle,
    vaddr: usize,
    len: usize,
}

impl Region {
    fn new(memory: &mut MemoryFacetClient, len: usize) -> Result<Self, IpcError> {
        let cap = memory.alloc_buffer(len as u64)?;
        let (vaddr, _) = buffer_map(cap, true)?;
        Ok(Self { cap, vaddr, len })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the vault never unmaps this memory. While others can read its
        // sealed copy, only `&mut self` can change it.
        unsafe { core::slice::from_raw_parts(self.vaddr as *const u8, self.len) }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts_mut(self.vaddr as *mut u8, self.len) }
    }
}

struct Memory {
    current: Region,
    next: Region,
    sealed: Region,
}

struct Reader {
    /// Position in the archive of the unread part.
    at: usize,
    end: usize,
}

#[derive(Default)]
struct Vault {
    random: Option<Cap<RandomSourceClient>>,
    facet: Option<Cap<MemoryFacetClient>>,
    load: Option<Cap<RecordLoadClient>>,
    replace: Option<Cap<RecordReplaceClient>>,
    key: Option<Key>,
    volume: u32,
    memory: Option<Memory>,
    reader: Option<Reader>,
    draft: Option<Draft>,
    streams: u64,
    reader_id: u64,
    writer_id: u64,
}

fn keep<T: TypedClient>(slot: &mut Option<Cap<T>>, cap: CapHandle) -> Result<(), IpcError> {
    *slot = Some(Cap::from_raw(cap)?);
    Ok(())
}

impl Vault {
    fn prepare(&mut self, volume: u32) -> Result<Memory, IpcError> {
        if self.memory.is_some() {
            return Err(IpcError::AlreadyStarted);
        }
        self.volume = volume;
        let facet = self.facet.as_mut().ok_or(IpcError::NotFound)?;
        Ok(Memory {
            current: Region::new(facet, ARCHIVE_LEN)?,
            next: Region::new(facet, ARCHIVE_LEN)?,
            sealed: Region::new(facet, sealed_len(ARCHIVE_LEN))?,
        })
    }

    /// Encrypt and save `next`, then make it current. Nothing changes on failure.
    fn save(&mut self) -> Result<(), IpcError> {
        let random = self.random.as_mut().ok_or(IpcError::NotFound)?;
        let mut nonce = [0; NONCE_LEN];
        let mut filled = 0;
        while filled < NONCE_LEN {
            filled += random.random(&mut nonce[filled..])? as usize;
        }
        let key = self.key.as_ref().ok_or(IpcError::NotFound)?;
        let memory = self.memory.as_mut().ok_or(IpcError::NotFound)?;
        encrypt(
            key,
            &nonce,
            self.volume,
            memory.next.bytes(),
            memory.sealed.bytes_mut(),
        )
        .map_err(|_| IpcError::Internal)?;
        let replace = self.replace.as_mut().ok_or(IpcError::NotFound)?;
        replace.replace(memory.sealed.cap)?;
        core::mem::swap(&mut memory.current, &mut memory.next);
        self.reader = None;
        Ok(())
    }

    fn archive(&self) -> Result<&[u8], IpcError> {
        Ok(self
            .memory
            .as_ref()
            .ok_or(IpcError::NotFound)?
            .current
            .bytes())
    }

    fn next_stream(&mut self) -> u64 {
        self.streams += 1;
        self.streams
    }
}

impl VaultAdmin for Vault {
    fn set_random(&mut self, cap: CapHandle) -> Result<(), IpcError> {
        keep(&mut self.random, cap)
    }

    fn set_memory(&mut self, cap: CapHandle) -> Result<(), IpcError> {
        keep(&mut self.facet, cap)
    }

    fn set_load(&mut self, cap: CapHandle) -> Result<(), IpcError> {
        keep(&mut self.load, cap)
    }

    fn set_replace(&mut self, cap: CapHandle) -> Result<(), IpcError> {
        keep(&mut self.replace, cap)
    }

    fn set_key(&mut self, cap: CapHandle) -> Result<(), IpcError> {
        let cap = Cap::<BufferClient>::from_raw(cap)?;
        let (vaddr, len) = buffer_map(cap.raw(), true)?;
        if len == KEY_LEN {
            // SAFETY: the mapping holds exactly one key.
            let shared = unsafe { &mut *(vaddr as *mut [u8; KEY_LEN]) };
            self.key = Some(Key(*shared));
            shared.zeroize();
        }
        buffer_unmap(vaddr)?;
        if len == KEY_LEN {
            Ok(())
        } else {
            Err(IpcError::InvalidArg)
        }
    }

    fn create(&mut self, volume: u32) -> Result<(), IpcError> {
        // New buffers are zero, which is an empty archive.
        self.memory = Some(self.prepare(volume)?);
        self.save()
    }

    fn open(&mut self, volume: u32) -> Result<(), IpcError> {
        let mut memory = self.prepare(volume)?;
        let facet = self.facet.as_ref().ok_or(IpcError::NotFound)?;
        let load = self.load.as_mut().ok_or(IpcError::NotFound)?;
        let record = Cap::<BufferClient>::from_raw(load.load(facet.raw())?)?;
        let (vaddr, len) = buffer_map(record.raw(), false)?;
        // SAFETY: this read-only mapping lasts until the unmap below.
        let sealed = unsafe { core::slice::from_raw_parts(vaddr as *const u8, len) };
        let key = self.key.as_ref().ok_or(IpcError::NotFound);
        let result = key
            .and_then(|key| decrypt(key, volume, sealed, memory.current.bytes_mut()).map_err(ipc));
        buffer_unmap(vaddr)?;
        result?;
        self.memory = Some(memory);
        Ok(())
    }
}

impl Files for Vault {
    fn name_at(&mut self, index: u32, out: &mut [u8]) -> Result<u32, IpcError> {
        let entry = entries(self.archive()?).nth(index as usize);
        let name = entry.ok_or(IpcError::NotFound)?.name;
        out.get_mut(..name.len())
            .ok_or(IpcError::BufferTooSmall)?
            .copy_from_slice(name);
        Ok(name.len() as u32)
    }

    fn size(&mut self, name: &[u8]) -> Result<u64, IpcError> {
        let entry = find(self.archive()?, name).ok_or(IpcError::NotFound)?;
        Ok(entry.data.len() as u64)
    }

    fn remove(&mut self, name: &[u8]) -> Result<(), IpcError> {
        self.draft = None;
        let memory = self.memory.as_mut().ok_or(IpcError::NotFound)?;
        remove(memory.current.bytes(), memory.next.bytes_mut(), name).map_err(ipc)?;
        self.save()
    }

    fn open(&mut self, name: &[u8]) -> Result<CapHandle, IpcError> {
        let archive = self.archive()?;
        let data = find(archive, name).ok_or(IpcError::NotFound)?.data;
        let at = data.as_ptr() as usize - archive.as_ptr() as usize;
        let end = at + data.len();
        self.reader = Some(Reader { at, end });
        self.reader_id = self.next_stream();
        mint_role(&INTERFACES, SOURCE, self.reader_id)
    }

    fn create(&mut self, name: &[u8]) -> Result<CapHandle, IpcError> {
        self.draft = None;
        let memory = self.memory.as_mut().ok_or(IpcError::NotFound)?;
        let draft = Draft::begin(memory.current.bytes(), memory.next.bytes_mut(), name);
        self.draft = Some(draft.map_err(ipc)?);
        self.writer_id = self.next_stream();
        mint_role(&INTERFACES, SINK, self.writer_id)
    }

    fn commit(&mut self) -> Result<(), IpcError> {
        let draft = self.draft.take().ok_or(IpcError::NotFound)?;
        let memory = self.memory.as_mut().ok_or(IpcError::NotFound)?;
        draft.finish(memory.next.bytes_mut());
        self.save()
    }
}

impl ByteSource for Vault {
    fn read(&mut self, out: &mut [u8]) -> Result<u32, IpcError> {
        let reader = self.reader.as_mut().ok_or(IpcError::Revoked)?;
        let memory = self.memory.as_ref().ok_or(IpcError::NotFound)?;
        let n = (reader.end - reader.at).min(out.len());
        out[..n].copy_from_slice(&memory.current.bytes()[reader.at..reader.at + n]);
        reader.at += n;
        Ok(n as u32)
    }
}

impl ByteSink for Vault {
    fn write(&mut self, data: &[u8]) -> Result<u32, IpcError> {
        let draft = self.draft.as_mut().ok_or(IpcError::Revoked)?;
        let memory = self.memory.as_mut().ok_or(IpcError::NotFound)?;
        draft.append(memory.next.bytes_mut(), data).map_err(ipc)?;
        Ok(data.len() as u32)
    }
}

fn vault_main() -> ! {
    let mut vault = Vault::default();
    serve(&INTERFACES, move |cx, payload, reply| {
        let method = cx.method_id;
        match cx.schema {
            VAULT_ADMIN_SCHEMA_HASH => {
                // Every admin method keeps the capability that it is sent.
                let cap = cx.take_cap();
                dispatch_vault_admin(&mut vault, method, payload, cap, reply)
            }
            FILES_SCHEMA_HASH => dispatch_files(&mut vault, method, payload, cx.recv_cap(), reply),
            BYTE_SOURCE_SCHEMA_HASH if cx.role == vault.reader_id => {
                dispatch_byte_source(&mut vault, method, payload, CAP_NONE, reply)
            }
            BYTE_SINK_SCHEMA_HASH if cx.role == vault.writer_id => {
                dispatch_byte_sink(&mut vault, method, payload, CAP_NONE, reply)
            }
            _ => Err(IpcError::Revoked),
        }
    })
}

cos_std::object_entry!(vault_main);
