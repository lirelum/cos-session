#![no_std]
#![no_main]

//! The console shared by login, the shell and the program it is running.
//!
//! Each capability carries the number of the session it was made for, and stops
//! working when the next one opens. The console never waits for its clients, so
//! Ctrl-C works while a program hangs.

use console::{CTRL_C, LineEditor};
use cos_sdk::{
    BYTE_SINK_SCHEMA_HASH, BYTE_SOURCE_SCHEMA_HASH, ByteSink, ByteSinkClient, ByteSource,
    CapHandle, IpcError, SpaceBankControlClient, dispatch_byte_sink, dispatch_byte_source,
};
use cos_std::Cap;
use cos_std::io::{CapWriter, Write};
use cos_std::object::{InterfaceDesc, mint_role, serve};
use session_proto::{
    CONSOLE_ADMIN_SCHEMA_HASH, CONSOLE_INPUT_SCHEMA_HASH, ConsoleAdmin, ConsoleInput,
    TERMINAL_SCHEMA_HASH, Terminal, dispatch_console_admin, dispatch_console_input,
    dispatch_terminal,
};

const fn iface(schema: cos_sdk::SchemaHash, roles: u64, grant: bool) -> InterfaceDesc {
    InterfaceDesc {
        schema,
        roles,
        grant,
    }
}

const SESSIONS: u64 = 1 << 32;
const TERMINAL: usize = 2;
const SOURCE: usize = 3;
const SINK: usize = 4;
static INTERFACES: [InterfaceDesc; 5] = [
    iface(CONSOLE_ADMIN_SCHEMA_HASH, 1, true),
    iface(CONSOLE_INPUT_SCHEMA_HASH, 1, false),
    iface(TERMINAL_SCHEMA_HASH, SESSIONS, true),
    iface(BYTE_SOURCE_SCHEMA_HASH, SESSIONS, false),
    iface(BYTE_SINK_SCHEMA_HASH, SESSIONS, false),
];

struct Console {
    out: Option<Cap<ByteSinkClient>>,
    editor: LineEditor,
    session: u64,
    job: Option<Cap<SpaceBankControlClient>>,
    interrupted: bool,
}

fn show(out: &Option<Cap<ByteSinkClient>>, data: &[u8]) -> Result<(), IpcError> {
    let out = out.as_ref().ok_or(IpcError::NotFound)?;
    CapWriter::from_cap(out.raw())
        .write_all(data)
        .map_err(|e| e.ipc_error().unwrap_or(IpcError::Internal))
}

impl Console {
    fn next_line(&mut self, echo: bool, out: &mut [u8]) -> Result<u32, IpcError> {
        let ready = self.editor.poll(echo, |data| {
            let _ = show(&self.out, data);
        });
        if !ready {
            return Err(IpcError::WouldBlock);
        }
        Ok(self.editor.take(out) as u32)
    }
}

impl ConsoleAdmin for Console {
    fn set_output(&mut self, out: CapHandle) -> Result<(), IpcError> {
        self.out = Some(Cap::from_raw(out)?);
        Ok(())
    }

    fn open_session(&mut self) -> Result<CapHandle, IpcError> {
        self.session += 1;
        self.editor.clear();
        self.job = None;
        mint_role(&INTERFACES, TERMINAL, self.session)
    }
}

impl ConsoleInput for Console {
    fn feed(&mut self, data: &[u8]) -> Result<(), IpcError> {
        for &byte in data {
            if byte == CTRL_C
                && let Some(mut job) = self.job.take()
            {
                self.interrupted = true;
                self.editor.clear();
                let _ = job.destroy_all();
                let _ = show(&self.out, b"^C\n");
            } else {
                self.editor.push(byte);
            }
        }
        Ok(())
    }
}

impl Terminal for Console {
    fn read_line(&mut self, echo: bool, out: &mut [u8]) -> Result<u32, IpcError> {
        self.next_line(echo, out)
    }

    fn input(&mut self) -> Result<CapHandle, IpcError> {
        mint_role(&INTERFACES, SOURCE, self.session)
    }

    fn output(&mut self) -> Result<CapHandle, IpcError> {
        mint_role(&INTERFACES, SINK, self.session)
    }

    fn begin_job(&mut self, job: CapHandle) -> Result<(), IpcError> {
        self.job = Some(Cap::from_raw(job)?);
        self.interrupted = false;
        Ok(())
    }

    fn end_job(&mut self) -> Result<bool, IpcError> {
        self.job = None;
        Ok(core::mem::take(&mut self.interrupted))
    }
}

impl ByteSource for Console {
    fn read(&mut self, out: &mut [u8]) -> Result<u32, IpcError> {
        self.next_line(true, out)
    }
}

impl ByteSink for Console {
    fn write(&mut self, data: &[u8]) -> Result<u32, IpcError> {
        show(&self.out, data)?;
        Ok(data.len() as u32)
    }
}

fn console_main() -> ! {
    let mut console = Console {
        out: None,
        editor: LineEditor::new(),
        session: 0,
        job: None,
        interrupted: false,
    };
    serve(&INTERFACES, move |cx, payload, reply| {
        let (method, cap) = (cx.method_id, cx.take_cap());
        let server = &mut console;
        // Only these two keep the capability they are sent.
        let result = match cx.schema {
            CONSOLE_ADMIN_SCHEMA_HASH => {
                return dispatch_console_admin(server, method, payload, cap, reply);
            }
            CONSOLE_INPUT_SCHEMA_HASH => {
                dispatch_console_input(server, method, payload, cap, reply)
            }
            _ if cx.role != server.session => Err(IpcError::Revoked),
            TERMINAL_SCHEMA_HASH => {
                return dispatch_terminal(server, method, payload, cap, reply);
            }
            BYTE_SOURCE_SCHEMA_HASH => dispatch_byte_source(server, method, payload, cap, reply),
            _ => dispatch_byte_sink(server, method, payload, cap, reply),
        };
        drop(Cap::<ByteSinkClient>::from_raw(cap));
        result
    })
}

cos_std::object_entry!(console_main);
