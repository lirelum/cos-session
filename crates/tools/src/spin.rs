#![no_std]
#![no_main]
//! Never finish, to show that Ctrl-C works.

use cos_std::{Context, io};

#[cos_std::main]
fn main(_cx: &mut Context<'_>) -> io::Result<()> {
    loop {
        core::hint::spin_loop();
    }
}
