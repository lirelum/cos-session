#![no_std]
#![no_main]

//! Login manager. It owns the accounts and the disk volumes, checks passwords,
//! and gives each session its own bank, vault and shell. Logging out destroys
//! that bank and every console capability made for the session.

use cos_sdk::{
    BLOCK_DEVICE_SCHEMA_HASH, BlockDeviceClient, BufferClient, ByteSinkClient, ByteSourceClient,
    CapHandle, IpcError, MemoryFacetClient, ObjectControlClient, OwnerFacetClient,
    RandomSourceClient, RecordLoadClient, RecordReplaceClient, SpaceBankControlClient,
    SpawnFacetClient, buffer_map, buffer_unmap, read_counter_us, yield_now,
};
use cos_std::io::{CapWriter, Write};
use cos_std::process::Command;
use cos_std::{Cap, CapRef, CodeToken, Context, ExitStatus, TypedClient};
use cos_store::{ObjectStoreClient, StoreAdminClient};
use login::{Account, Accounts, Fresh, TABLE_LEN, delay_us, valid_name};
use session_crypto::{Block, Cost, KEY_LEN, Key, NONCE_LEN, SALT_LEN, Zeroize, self_test};
use session_proto::{
    ConsoleAdminClient, ConsoleInputClient, FilesClient, InputPumpClient, PROGRAMS_VAR,
    TerminalClient, VaultAdminClient, VolumesAdminClient, login_slots as slot, shell_exit,
    shell_slots,
};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const MIN_PASSWORD: usize = 8;

type Res<T> = Result<T, IpcError>;
/// `Err` holds a message for the user.
type Told<T> = Result<T, &'static str>;

/// A line of input, erased when dropped.
struct Line {
    bytes: [u8; 256],
    len: usize,
}

impl Line {
    fn text(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// An object in its own bank, or in a shared one.
fn start(spawn: &mut SpawnFacetClient, code: CapHandle) -> Res<Cap<OwnerFacetClient>> {
    let mut control = Cap::<ObjectControlClient>::from_raw(spawn.spawn(code)?)?;
    Cap::from_raw(control.owner_facet()?)
}

fn facet<T: TypedClient>(owner: &mut OwnerFacetClient, config: u64) -> Res<Cap<T>> {
    Cap::from_raw(owner.mint_facet(T::SCHEMA_HASH, config)?)
}

struct Bank {
    control: Cap<SpaceBankControlClient>,
    spawn: Cap<SpawnFacetClient>,
    memory: Cap<MemoryFacetClient>,
}

impl Bank {
    fn new(parent: &mut SpawnFacetClient, bytes: u64, objects: u64) -> Res<Self> {
        let mut control =
            Cap::<SpaceBankControlClient>::from_raw(parent.sub_bank(bytes, objects)?)?;
        Ok(Self {
            spawn: Cap::from_raw(control.spawn_facet()?)?,
            memory: Cap::from_raw(control.memory_facet()?)?,
            control,
        })
    }
}

/// Everything in the bank is destroyed when this is dropped.
struct Temporary(Bank);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = self.0.control.destroy_all();
    }
}

struct Login {
    bank: Bank,
    console: Cap<ConsoleAdminClient>,
    terminal: Cap<TerminalClient>,
    volumes: Cap<OwnerFacetClient>,
    random: CapHandle,
    code_store: CapHandle,
    code_vault: CapHandle,
    code_shell: CapHandle,
    accounts: Accounts,
    load: Cap<RecordLoadClient>,
    replace: Cap<RecordReplaceClient>,
    account_store: Cap<ObjectStoreClient>,
    table: Cap<BufferClient>,
    hash_memory: &'static mut [Block],
}

impl Login {
    fn open_store(
        &mut self,
        bank: &mut Bank,
        volume: u32,
    ) -> Res<(Cap<RecordLoadClient>, Cap<RecordReplaceClient>)> {
        let mut store = open_store(&mut self.volumes, self.code_store, bank, volume)?;
        Ok((facet(&mut store, 0)?, facet(&mut store, 0)?))
    }

    fn random<const N: usize>(&self) -> Res<[u8; N]> {
        let mut source = RandomSourceClient::from_cap(self.random);
        let mut out = [0; N];
        let mut filled = 0;
        while filled < N {
            filled += source.random(&mut out[filled..])? as usize;
        }
        Ok(out)
    }

    fn save_accounts(&mut self) -> Res<()> {
        let (vaddr, _) = buffer_map(self.table.raw(), true)?;
        // SAFETY: the buffer is TABLE_LEN bytes, and the store reads it only
        // during `replace` below.
        self.accounts
            .encode(unsafe { &mut *(vaddr as *mut [u8; TABLE_LEN]) });
        buffer_unmap(vaddr)?;
        self.replace.replace(self.table.raw())?;
        // The store keeps the previous table, in which an old password works.
        self.account_store.reclaim()
    }

    /// Start a new console session, which ends the previous one.
    fn renew_terminal(&mut self) -> Res<()> {
        let next = Cap::from_raw(self.console.open_session()?)?;
        let mut old = core::mem::replace(&mut self.terminal, next);
        // Nothing from the last session may still work. Stop here if it does.
        if old.read_line(false, &mut [0; 1]) != Err(IpcError::Revoked) {
            panic!("the previous session can still use the console");
        }
        Ok(())
    }

    fn output(&mut self) -> Res<(Cap<ByteSinkClient>, CapWriter)> {
        let cap = Cap::<ByteSinkClient>::from_raw(self.terminal.output()?)?;
        let writer = CapWriter::from_cap(cap.raw());
        Ok((cap, writer))
    }

    fn say(&mut self, text: core::fmt::Arguments<'_>) {
        if let Ok((_cap, mut out)) = self.output() {
            let _ = out.write_fmt(text);
        }
    }

    /// Ask for a line. Empty input, Ctrl-C and Ctrl-D all give `None`.
    fn ask(&mut self, prompt: &str, echo: bool) -> Res<Option<Line>> {
        self.say(format_args!("{prompt}"));
        let mut line = Line {
            bytes: [0; 256],
            len: 0,
        };
        line.len = loop {
            match self.terminal.read_line(echo, &mut line.bytes) {
                Err(IpcError::WouldBlock) => yield_now(),
                n => break n? as usize,
            }
        };
        line.len = line.len.saturating_sub(1);
        Ok((line.len > 0).then_some(line))
    }

    fn ask_new_password(&mut self) -> Res<Told<Line>> {
        let Some(first) = self.ask("New password: ", false)? else {
            return Ok(Err("Cancelled."));
        };
        if first.len < MIN_PASSWORD {
            return Ok(Err("Use at least 8 characters."));
        }
        match self.ask("Repeat password: ", false)? {
            Some(second) if second.text() == first.text() => Ok(Ok(first)),
            _ => Ok(Err("The passwords do not match.")),
        }
    }

    fn seal_account(&mut self, name: &[u8], volume: u32, password: &Line, key: &Key) -> Res<bool> {
        let fresh = Fresh {
            salt: self.random::<SALT_LEN>()?,
            nonce: self.random::<NONCE_LEN>()?,
        };
        let account = Account::new(
            name,
            volume,
            password.text(),
            key,
            fresh,
            Cost::DEFAULT,
            self.hash_memory,
        );
        erase(self.hash_memory);
        if !account.is_some_and(|account| self.accounts.put(account)) {
            return Ok(false);
        }
        if let Err(e) = self.save_accounts() {
            // Do not let anyone rely on an account that is not on the disk.
            self.accounts = read_accounts(&mut self.load, &self.bank.memory)?;
            return Err(e);
        }
        Ok(true)
    }

    #[inline(never)]
    fn create_account(&mut self) -> Res<Told<()>> {
        let Some(volume) = self.accounts.next_volume() else {
            return Ok(Err("There is no room for another user."));
        };
        let Some(name) = self.ask("New user name: ", true)? else {
            return Ok(Err("Cancelled."));
        };
        if !valid_name(name.text()) {
            return Ok(Err(
                "Use 1 to 31 lowercase letters, digits, - or _, starting with a letter.",
            ));
        }
        if self.accounts.find(name.text()).is_some() {
            return Ok(Err("That name is taken."));
        }
        let password = match self.ask_new_password()? {
            Ok(password) => password,
            Err(why) => return Ok(Err(why)),
        };
        let key = Key(self.random::<KEY_LEN>()?);
        // Save the vault first. An account whose vault is missing is an error.
        let mut session = Temporary(self.session_bank()?);
        self.open_vault(&mut session.0, volume, &key, true)?;
        drop(session);
        if !self.seal_account(name.text(), volume, &password, &key)? {
            return Err(IpcError::Internal);
        }
        self.say(format_args!("Created {}.\n", Name(name.text())));
        Ok(Ok(()))
    }

    #[inline(never)]
    fn change_password(&mut self, user: usize, key: &Key) -> Res<Told<()>> {
        let account = *self.accounts.get(user).ok_or(IpcError::Internal)?;
        let Some(old) = self.ask("Current password: ", false)? else {
            return Ok(Err("Cancelled."));
        };
        let known = account.unlock(old.text(), self.hash_memory).is_ok();
        erase(self.hash_memory);
        if !known {
            self.wait(delay_us(1));
            return Ok(Err("That is not your current password."));
        }
        let new = match self.ask_new_password()? {
            Ok(new) => new,
            Err(why) => return Ok(Err(why)),
        };
        if !self.seal_account(account.name(), account.volume, &new, key)? {
            return Err(IpcError::Internal);
        }
        self.say(format_args!("Password changed.\n"));
        Ok(Ok(()))
    }

    fn wait(&self, us: u64) {
        let start = read_counter_us();
        while read_counter_us() - start < us {
            yield_now();
        }
    }

    /// Ask for a name and password once.
    #[inline(never)]
    fn authenticate(&mut self, failures: &mut u32) -> Res<Option<(usize, Key)>> {
        let Some(name) = self.ask("login: ", true)? else {
            return Ok(None);
        };
        let Some(password) = self.ask("Password: ", false)? else {
            return Ok(None);
        };
        let user = self.accounts.find(name.text());
        // Do the same work for an unknown name, so that timing does not show
        // which names exist.
        let account = *self
            .accounts
            .get(user.unwrap_or(0))
            .ok_or(IpcError::Internal)?;
        let key = account.unlock(password.text(), self.hash_memory);
        erase(self.hash_memory);
        if let (Some(user), Ok(key)) = (user, key) {
            *failures = 0;
            return Ok(Some((user, key)));
        }
        *failures += 1;
        self.wait(delay_us(*failures));
        self.say(format_args!("Login incorrect.\n"));
        Ok(None)
    }

    fn session_bank(&mut self) -> Res<Bank> {
        Bank::new(&mut self.bank.spawn, 16 * MIB, 3072)
    }

    /// Start a store and vault in `bank` and give the vault the user's key.
    fn open_vault(
        &mut self,
        bank: &mut Bank,
        volume: u32,
        key: &Key,
        create: bool,
    ) -> Res<Cap<FilesClient>> {
        let (load, replace) = self.open_store(bank, volume)?;
        let mut owner = start(&mut bank.spawn, self.code_vault)?;
        let mut admin = facet::<VaultAdminClient>(&mut owner, 0)?;
        admin.set_random(self.random)?;
        admin.set_memory(bank.memory.raw())?;
        admin.set_load(load.raw())?;
        admin.set_replace(replace.raw())?;
        // The key travels in shared memory, because messages leave copies behind.
        let shared = Cap::<BufferClient>::from_raw(bank.memory.alloc_buffer(KEY_LEN as u64)?)?;
        let (vaddr, _) = buffer_map(shared.raw(), true)?;
        // SAFETY: the new buffer holds KEY_LEN bytes and nobody else has it yet.
        unsafe { *(vaddr as *mut [u8; KEY_LEN]) = key.0 };
        buffer_unmap(vaddr)?;
        admin.set_key(shared.raw())?;
        if create {
            admin.create(volume)?;
        } else {
            admin.open(volume)?;
        }
        facet(&mut owner, 0)
    }

    /// Run shells for `user` until they log out. Returns true to power off.
    #[inline(never)]
    fn session(&mut self, cx: &Context<'_>, user: usize, key: Key) -> Res<bool> {
        let account = *self.accounts.get(user).ok_or(IpcError::Internal)?;
        let mut session = Temporary(self.session_bank()?);
        let files = match self.open_vault(&mut session.0, account.volume, &key, false) {
            Ok(files) => files,
            Err(e) => {
                self.say(format_args!("Your files are missing or damaged ({e:?}).\n"));
                return Ok(false);
            }
        };
        loop {
            // The shell and what it runs live here, out of reach of the vault.
            let mut user_bank = Temporary(Bank::new(&mut session.0.spawn, 6 * MIB, 1024)?);
            let status = self.run_shell(cx, &account, &files, &mut user_bank.0);
            drop(user_bank);
            // Whatever the shell held of the console stops working here.
            self.renew_terminal()?;
            let asked = match status {
                Ok(status) => status.code(),
                Err(_) => {
                    self.say(format_args!("The shell stopped unexpectedly.\n"));
                    return Ok(false);
                }
            };
            let told = match asked {
                shell_exit::CHANGE_PASSWORD => self.change_password(user, &key)?,
                shell_exit::ADD_USER if user == 0 => self.create_account()?,
                shell_exit::ADD_USER => Err("Only the first user can add others."),
                shell_exit::POWER_OFF => return Ok(true),
                _ => return Ok(false),
            };
            erase_stack();
            if let Err(why) = told {
                self.say(format_args!("{why}\n"));
            }
        }
    }

    fn run_shell(
        &mut self,
        cx: &Context<'_>,
        account: &Account,
        files: &Cap<FilesClient>,
        bank: &mut Bank,
    ) -> Result<ExitStatus, cos_std::process::LaunchError> {
        let output = Cap::<ByteSinkClient>::from_raw(self.terminal.output()?)?;
        let jobs = Bank::new(&mut bank.spawn, 5 * MIB, 896)?;
        let mut shell = Command::new(CapRef::from_raw(self.code_shell));
        shell
            .stdout(output.borrow())
            .stderr(output.borrow())
            .env(b"USER", account.name())
            .cap(shell_slots::TERMINAL, self.terminal.borrow())
            .cap(shell_slots::FILES, files.borrow())
            .cap(shell_slots::BANK, jobs.control.borrow());
        if let Some(names) = cx.var(PROGRAMS_VAR) {
            shell.env(PROGRAMS_VAR, names);
            for i in 0..names.split(|&b| b == b' ').count() as u32 {
                if let Some(code) = cx.cap::<CodeToken>(slot::FIRST_PROGRAM + i) {
                    shell.cap(shell_slots::FIRST_PROGRAM + i, code);
                }
            }
        }
        shell.status(&mut bank.spawn, Some(&mut bank.memory))
    }
}

/// Printable form of a validated account name.
struct Name<'a>(&'a [u8]);

impl core::fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(core::str::from_utf8(self.0).unwrap_or("?"))
    }
}

fn erase(memory: &mut [Block]) {
    memory.fill(Block::new());
    core::hint::black_box(memory);
}

/// Overwrite the unused part of the stack. Moving and hashing passwords and keys
/// leaves copies there. Call this from outside the functions that handle them.
#[inline(never)]
fn erase_stack() {
    let mut unused = [0u8; 40 * 1024];
    cos_sdk::erase(&mut unused);
}

fn open_store(
    volumes: &mut OwnerFacetClient,
    code: CapHandle,
    bank: &mut Bank,
    volume: u32,
) -> Res<Cap<OwnerFacetClient>> {
    let device = volumes.mint_facet(BLOCK_DEVICE_SCHEMA_HASH, volume as u64)?;
    let device = Cap::<BlockDeviceClient>::from_raw(device)?;
    let mut owner = start(&mut bank.spawn, code)?;
    let mut admin = facet::<StoreAdminClient>(&mut owner, 0)?;
    admin.set_device(device.raw())?;
    admin.attach_io_mem(bank.memory.raw())?;
    Ok(owner)
}

/// An empty store means a new disk. Anything unreadable is an error, so that a
/// damaged table never looks like an invitation to set up the first user.
fn read_accounts(load: &mut RecordLoadClient, memory: &MemoryFacetClient) -> Res<Accounts> {
    let record = match load.load(memory.raw_cap()) {
        Ok(record) => Cap::<BufferClient>::from_raw(record)?,
        Err(IpcError::NotFound) => return Ok(Accounts::default()),
        Err(e) => return Err(e),
    };
    let (vaddr, len) = buffer_map(record.raw(), false)?;
    // SAFETY: this read-only mapping lasts until the unmap below.
    let accounts =
        Accounts::decode(unsafe { core::slice::from_raw_parts(vaddr as *const u8, len) });
    buffer_unmap(vaddr)?;
    accounts.ok_or(IpcError::InvalidArg)
}

fn cap<T: TypedClient>(cx: &Context<'_>, slot: u32) -> Res<CapHandle> {
    cx.cap::<T>(slot).map(|c| c.raw()).ok_or(IpcError::NotFound)
}

fn setup(cx: &Context<'_>) -> Res<Login> {
    let mut out = CapWriter::from_cap(cap::<ByteSinkClient>(cx, slot::SERIAL_OUT)?);
    let code = |slot| cap::<CodeToken>(cx, slot);
    let mut control =
        SpaceBankControlClient::from_cap(cap::<SpaceBankControlClient>(cx, slot::BANK)?);
    let mut root = Cap::<SpawnFacetClient>::from_raw(control.spawn_facet()?)?;
    // For as long as login runs.
    let mut bank = Bank::new(&mut root, 80 * MIB, 11000)?;
    let mut services = Bank::new(&mut bank.spawn, 4 * MIB, 512)?;

    let mut owner = start(&mut services.spawn, code(slot::CODE_CONSOLE)?)?;
    let mut console = facet::<ConsoleAdminClient>(&mut owner, 0)?;
    console.set_output(cap::<ByteSinkClient>(cx, slot::SERIAL_OUT)?)?;
    let input = facet::<ConsoleInputClient>(&mut owner, 0)?;
    let terminal = Cap::from_raw(console.open_session()?)?;
    let mut owner = start(&mut services.spawn, code(slot::CODE_PUMP)?)?;
    let mut pump = facet::<InputPumpClient>(&mut owner, 0)?;
    pump.set_source(cap::<ByteSourceClient>(cx, slot::SERIAL_IN)?)?;
    pump.start(input.raw())?;

    let mut volumes = start(&mut services.spawn, code(slot::CODE_VOLUMES)?)?;
    facet::<VolumesAdminClient>(&mut volumes, 0)?
        .set_disk(cap::<BlockDeviceClient>(cx, slot::DISK)?)
        .inspect_err(|_| {
            let _ = writeln!(out, "The disk is missing or too small.");
        })?;
    let code_store = code(slot::CODE_STORE)?;
    let mut store = open_store(&mut volumes, code_store, &mut services, 0);
    let accounts = store.as_mut().map_err(|e| *e).and_then(|store| {
        let mut load = facet::<RecordLoadClient>(store, 0)?;
        Ok((read_accounts(&mut load, &services.memory)?, load))
    });
    if accounts.is_err() {
        let _ = writeln!(out, "The account table is damaged.");
    }
    let (accounts, load) = accounts?;
    let mut store = store?;

    let table = Cap::from_raw(services.memory.alloc_buffer(TABLE_LEN as u64)?)?;
    let blocks = Cost::DEFAULT.memory_kib as usize;
    let memory = bank
        .memory
        .alloc_buffer((blocks * size_of::<Block>()) as u64)?;
    let (vaddr, _) = buffer_map(memory, true)?;
    // SAFETY: pages are aligned for Block, all-zero bytes are a valid Block, and
    // this mapping is never removed or shared.
    let hash_memory = unsafe { core::slice::from_raw_parts_mut(vaddr as *mut Block, blocks) };
    if !self_test(hash_memory) {
        let _ = writeln!(out, "The encryption self-test failed.");
        return Err(IpcError::Internal);
    }
    Ok(Login {
        bank,
        console,
        terminal,
        volumes,
        random: cap::<RandomSourceClient>(cx, slot::RANDOM)?,
        code_store,
        code_vault: code(slot::CODE_VAULT)?,
        code_shell: code(slot::CODE_SHELL)?,
        accounts,
        load,
        replace: facet(&mut store, 0)?,
        account_store: facet(&mut store, 0)?,
        table,
        hash_memory,
    })
}

fn run(cx: &mut Context<'_>) -> Res<()> {
    let mut login = setup(cx)?;
    let mut failures = 0;
    loop {
        erase_stack();
        login.renew_terminal()?;
        if login.accounts.is_empty() {
            login.say(format_args!(
                "\nThis disk has no users yet. Create the first one.\n"
            ));
            if let Err(why) = login.create_account()? {
                login.say(format_args!("{why}\n"));
            }
            continue;
        }
        login.say(format_args!("\ncapability-os\n"));
        let user = login.authenticate(&mut failures)?;
        erase_stack();
        if let Some((user, key)) = user
            && login.session(cx, user, key)?
        {
            return Ok(());
        }
    }
}

/// Exits normally only when a user asks to power off.
#[cos_std::main]
fn main(cx: &mut Context<'_>) -> ExitStatus {
    match run(cx) {
        Ok(()) => ExitStatus::SUCCESS,
        Err(e) => {
            let _ = writeln!(cx.stderr, "login: {e:?}");
            ExitStatus::FAILURE
        }
    }
}
