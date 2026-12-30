#![no_std]
#![no_main]
//! Try things that a program has no capability for. The kernel's debug calls
//! must not exist in a login image, so the first one should stop this program.

use cos_std::{Context, io};

#[cos_std::main]
fn main(cx: &mut Context<'_>) -> io::Result<()> {
    writeln!(cx.stdout, "probe: calling the kernel's debug print")?;
    cx.stdout.flush()?;
    for &byte in b"FORGED-OUTPUT\n" {
        // SAFETY: seL4_DebugPutChar takes one register and touches no memory.
        unsafe {
            core::arch::asm!("svc #0", in("x7") -9i64, inout("x0") byte as u64 => _);
        }
    }
    writeln!(cx.stdout, "PROBE-SURVIVED")?;
    Ok(())
}
