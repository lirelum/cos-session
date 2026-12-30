#![no_std]
#![no_main]

//! Polls the serial input and hands what arrives to the console. It is separate
//! because the console must be free to answer requests at any time.

use cos_sdk::{
    ByteSourceClient, CAP_NONE, CapHandle, IpcError, MAX_INLINE_PAYLOAD, reply_only_raw, yield_now,
};
use cos_std::Cap;
use cos_std::object::{InterfaceDesc, serve};
use session_proto::{ConsoleInputClient, INPUT_PUMP_SCHEMA_HASH, InputPump, dispatch_input_pump};

static INTERFACES: [InterfaceDesc; 1] = [InterfaceDesc {
    schema: INPUT_PUMP_SCHEMA_HASH,
    roles: 1,
    grant: true,
}];

#[derive(Default)]
struct Pump {
    source: Option<Cap<ByteSourceClient>>,
}

impl InputPump for Pump {
    fn set_source(&mut self, source: CapHandle) -> Result<(), IpcError> {
        self.source = Some(Cap::from_raw(source)?);
        Ok(())
    }

    fn start(&mut self, console: CapHandle) -> Result<(), IpcError> {
        let mut source = self.source.take().ok_or(IpcError::NotFound)?;
        let mut console = Cap::<ConsoleInputClient>::from_raw(console)?;
        reply_only_raw(Ok((0, CAP_NONE)), &[]);
        let mut buf = [0; MAX_INLINE_PAYLOAD / 2];
        loop {
            match source.read(&mut buf) {
                Ok(n) if n > 0 => {
                    let n = n as usize;
                    let _ = console.feed(&buf[..n]);
                    buf[..n].fill(0);
                    core::hint::black_box(&mut buf);
                }
                _ => yield_now(),
            }
        }
    }
}

fn pump_main() -> ! {
    let mut pump = Pump::default();
    serve(&INTERFACES, move |cx, payload, reply| {
        let (method, cap) = (cx.method_id, cx.take_cap());
        dispatch_input_pump(&mut pump, method, payload, cap, reply)
    })
}

cos_std::object_entry!(pump_main);
