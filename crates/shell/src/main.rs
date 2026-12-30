#![no_std]
#![no_main]

//! Interactive shell. It holds the user's files, terminal and a bank for the
//! programs it runs. It has no password, key or access to other users. Anything
//! that needs those is a request to `login`, sent as the exit status.

use cos_sdk::{
    ByteSinkClient, ByteSourceClient, IpcError, MemoryFacetClient, SpaceBankControlClient,
    SpawnFacetClient, yield_now,
};
use cos_std::io::{CapReader, CapWriter, Read, Write};
use cos_std::process::{Command, LaunchError};
use cos_std::{Cap, CapHandle, CapRef, CodeToken, Context, ExitStatus};
use session_proto::{
    FilesClient, MAX_FILE_NAME, PROGRAMS_VAR, TerminalClient, shell_exit, shell_slots as slot,
};

const HELP: &str = "\
ls                      list your files
cat FILE                show a file
write FILE              type a file, ending with Ctrl-D on an empty line
rm FILE                 delete a file
passwd                  change your password
adduser                 add a user (first user only)
logout, poweroff        end the session, or stop the machine
PROGRAM [ARG]... [< FILE] [> FILE]
                        run a program; Ctrl-C stops it
";
const MAX_WORDS: usize = 16;
const MAX_PROGRAMS: usize = 8;
const JOB_BYTES: u64 = 4 * 1024 * 1024;
const JOB_OBJECTS: u64 = 512;

type Told = Result<(), &'static str>;

fn describe(e: IpcError) -> &'static str {
    match e {
        IpcError::NotFound => "no such file",
        IpcError::InvalidArg => "that name is not allowed",
        IpcError::OutOfMemory => "there is not enough space",
        _ => "the files are not available",
    }
}

struct Shell<'a> {
    terminal: TerminalClient,
    files: FilesClient,
    spawn: SpawnFacetClient,
    output: CapRef<'a, ByteSinkClient>,
    names: &'a [u8],
    codes: &'a [Option<CapHandle>],
}

fn words(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|b| b.is_ascii_whitespace())
        .filter(|w| !w.is_empty())
}

impl Shell<'_> {
    fn out(&self) -> CapWriter {
        CapWriter::from_cap(self.output.raw())
    }

    /// Read a line with its newline. Returns 0 at the end of input.
    fn read_line(&mut self, buf: &mut [u8]) -> Result<usize, IpcError> {
        loop {
            match self.terminal.read_line(true, buf) {
                Err(IpcError::WouldBlock) => yield_now(),
                n => return Ok(n? as usize),
            }
        }
    }

    fn list(&mut self) -> Told {
        let mut name = [0; MAX_FILE_NAME];
        for index in 0.. {
            let len = match self.files.name_at(index, &mut name) {
                Err(IpcError::NotFound) => break,
                n => n.map_err(describe)? as usize,
            };
            let size = self.files.size(&name[..len]).map_err(describe)?;
            let mut out = self.out();
            let _ = write!(out, "{size:>8} ");
            let _ = out.write_all(&name[..len]);
            let _ = out.write_all(b"\n");
        }
        Ok(())
    }

    fn open(&mut self, name: &[u8]) -> Result<Cap<ByteSourceClient>, &'static str> {
        self.files
            .open(name)
            .and_then(Cap::from_raw)
            .map_err(describe)
    }

    fn create(&mut self, name: &[u8]) -> Result<Cap<ByteSinkClient>, &'static str> {
        self.files
            .create(name)
            .and_then(Cap::from_raw)
            .map_err(describe)
    }

    fn show(&mut self, name: &[u8]) -> Told {
        let source = self.open(name)?;
        let mut reader = CapReader::from_cap(source.raw());
        let mut buf = [0; 512];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => self
                    .out()
                    .write_all(&buf[..n])
                    .map_err(|_| "cannot write")?,
                Err(_) => return Err("cannot read the file"),
            }
        }
    }

    fn write(&mut self, name: &[u8]) -> Told {
        let sink = self.create(name)?;
        let mut buf = [0; 256];
        loop {
            let n = self.read_line(&mut buf).map_err(describe)?;
            if n == 0 {
                return self.files.commit().map_err(describe);
            }
            CapWriter::from_cap(sink.raw())
                .write_all(&buf[..n])
                .map_err(|_| "there is not enough space; nothing was saved")?;
        }
    }

    fn program(&self, name: &[u8]) -> Option<CapHandle> {
        let index = self.names.split(|&b| b == b' ').position(|n| n == name)?;
        *self.codes.get(index)?
    }

    fn run(&mut self, args: &[&[u8]]) -> Told {
        let mut plain: [&[u8]; MAX_WORDS] = [&[]; MAX_WORDS];
        let (mut count, mut from, mut to) = (0, None, None);
        let mut args = args.iter();
        while let Some(&arg) = args.next() {
            match arg {
                b"<" => from = Some(*args.next().ok_or("name a file after <")?),
                b">" => to = Some(*args.next().ok_or("name a file after >")?),
                _ => {
                    plain[count] = arg;
                    count += 1;
                }
            }
        }
        let name = *plain[..count].first().ok_or("name a program first")?;
        let code = self.program(name).ok_or("unknown command; try help")?;
        let input = match from {
            Some(file) => self.open(file)?,
            None => self
                .terminal
                .input()
                .and_then(Cap::from_raw)
                .map_err(|_| "the terminal is not available")?,
        };
        let saved = to.map(|file| self.create(file)).transpose()?;

        let mut command = Command::new(CapRef::from_raw(code));
        command
            .stdin(input.borrow())
            .stdout(saved.as_ref().map_or(self.output, |s| s.borrow()))
            .stderr(self.output);
        plain[1..count].iter().for_each(|arg| {
            command.arg(arg);
        });
        let (result, interrupted) = run_job(&mut self.spawn, &mut self.terminal, &command)
            .map_err(|_| "there is no room to run it")?;
        if interrupted {
            return Err("stopped");
        }
        match result {
            Ok(status) if status.success() => {}
            Ok(status) => {
                let _ = writeln!(self.out(), "{status}");
                return Ok(());
            }
            Err(LaunchError::Faulted) => return Err("the program crashed"),
            Err(_) => return Err("the program could not run"),
        }
        match saved {
            Some(_) => self.files.commit().map_err(describe),
            None => Ok(()),
        }
    }

    /// Returns an exit status to end the shell.
    fn execute(&mut self, line: &[u8]) -> Result<Option<i32>, &'static str> {
        let mut list: [&[u8]; MAX_WORDS] = [&[]; MAX_WORDS];
        let mut count = 0;
        for word in words(line) {
            *list.get_mut(count).ok_or("too many words")? = word;
            count += 1;
        }
        match &list[..count] {
            [] => {}
            [b"help"] => {
                let mut out = self.out();
                let _ = out.write_all(HELP.as_bytes());
                let _ = out.write_all(b"programs: ");
                let _ = out.write_all(self.names);
                let _ = out.write_all(b"\n");
            }
            [b"ls"] => self.list()?,
            [b"cat", name] => self.show(name)?,
            [b"write", name] => self.write(name)?,
            [b"rm", name] => self.files.remove(name).map_err(describe)?,
            [b"passwd"] => return Ok(Some(shell_exit::CHANGE_PASSWORD)),
            [b"adduser"] => return Ok(Some(shell_exit::ADD_USER)),
            [b"logout" | b"exit"] => return Ok(Some(shell_exit::LOGOUT)),
            [b"poweroff"] => return Ok(Some(shell_exit::POWER_OFF)),
            [b"cat" | b"write" | b"rm", ..] => return Err("name one file"),
            args => self.run(args)?,
        }
        Ok(None)
    }
}

/// Run `command` in a new bank that Ctrl-C destroys. Returns whether it did.
fn run_job(
    spawn: &mut SpawnFacetClient,
    terminal: &mut TerminalClient,
    command: &Command<'_>,
) -> Result<(Result<ExitStatus, LaunchError>, bool), IpcError> {
    let bank = spawn.sub_bank(JOB_BYTES, JOB_OBJECTS)?;
    let mut bank = Cap::<SpaceBankControlClient>::from_raw(bank)?;
    let mut run = || {
        let mut spawn = Cap::<SpawnFacetClient>::from_raw(bank.spawn_facet()?)?;
        let mut memory = Cap::<MemoryFacetClient>::from_raw(bank.memory_facet()?)?;
        terminal.begin_job(bank.raw())?;
        let result = command.status(&mut spawn, Some(&mut memory));
        Ok((result, terminal.end_job()?))
    };
    let result = run();
    let _ = bank.destroy_all();
    result
}

#[cos_std::main]
fn main(cx: &mut Context<'_>) -> ExitStatus {
    let caps = (|| {
        Some((
            cx.cap::<TerminalClient>(slot::TERMINAL)?.raw(),
            cx.cap::<FilesClient>(slot::FILES)?.raw(),
            cx.cap::<SpaceBankControlClient>(slot::BANK)?.raw(),
        ))
    })();
    let Some((terminal, files, bank)) = caps else {
        return ExitStatus::FAILURE;
    };
    let mut terminal = TerminalClient::from_cap(terminal);
    let (Ok(output), Ok(spawn)) = (
        terminal.output().and_then(Cap::<ByteSinkClient>::from_raw),
        SpaceBankControlClient::from_cap(bank).spawn_facet(),
    ) else {
        return ExitStatus::FAILURE;
    };
    let codes: [Option<CapHandle>; MAX_PROGRAMS] = core::array::from_fn(|i| {
        cx.cap::<CodeToken>(slot::FIRST_PROGRAM + i as u32)
            .map(|c| c.raw())
    });
    let mut shell = Shell {
        terminal,
        files: FilesClient::from_cap(files),
        spawn: SpawnFacetClient::from_cap(spawn),
        output: output.borrow(),
        names: cx.var(PROGRAMS_VAR).unwrap_or(b""),
        codes: &codes,
    };
    let user = cx.var(b"USER").unwrap_or(b"");
    let mut line = [0; 256];
    loop {
        let mut out = shell.out();
        let _ = out.write_all(user);
        let _ = out.write_all(b"> ");
        let n = match shell.read_line(&mut line) {
            Ok(0) => return ExitStatus(shell_exit::LOGOUT),
            Ok(n) => n,
            Err(_) => return ExitStatus::FAILURE,
        };
        match shell.execute(&line[..n]) {
            Ok(Some(status)) => return ExitStatus(status),
            Ok(None) => {}
            Err(why) => {
                let _ = writeln!(shell.out(), "{why}");
            }
        }
    }
}
