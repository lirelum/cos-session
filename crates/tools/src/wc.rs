#![no_std]
#![no_main]
//! Count lines, words and bytes from standard input.

use cos_std::{Context, io};

#[cos_std::main]
fn main(cx: &mut Context<'_>) -> io::Result<()> {
    let (mut lines, mut words, mut bytes) = (0u64, 0u64, 0u64);
    let mut in_word = false;
    let mut buf = [0; 512];
    loop {
        let n = cx.stdin.read(&mut buf)?;
        if n == 0 {
            return writeln!(cx.stdout, "{lines} {words} {bytes}").map_err(Into::into);
        }
        bytes += n as u64;
        for &b in &buf[..n] {
            lines += u64::from(b == b'\n');
            let space = b.is_ascii_whitespace();
            words += u64::from(!space && !in_word);
            in_word = !space;
        }
    }
}
