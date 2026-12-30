#![no_std]
//! Interfaces between the session programs, and the capability slots that each
//! one is launched with.

mod generated;
pub use generated::*;

/// Slots that the boot program gives to `login`, after the standard ones.
pub mod login_slots {
    pub const BANK: u32 = 4;
    pub const SERIAL_IN: u32 = 5;
    pub const DISK: u32 = 6;
    pub const RANDOM: u32 = 7;
    pub const CODE_CONSOLE: u32 = 8;
    pub const CODE_PUMP: u32 = 9;
    pub const CODE_VOLUMES: u32 = 10;
    pub const CODE_STORE: u32 = 11;
    pub const CODE_VAULT: u32 = 12;
    pub const CODE_SHELL: u32 = 13;
    pub const SERIAL_OUT: u32 = 14;
    /// The first of the programs listed in the `PROGRAMS` variable.
    pub const FIRST_PROGRAM: u32 = 15;
}

/// Slots that `login` gives to the shell, after the standard ones.
pub mod shell_slots {
    pub const TERMINAL: u32 = 4;
    pub const FILES: u32 = 5;
    pub const BANK: u32 = 6;
    pub const FIRST_PROGRAM: u32 = 7;
}

/// Names of the programs in consecutive slots, separated by spaces.
pub const PROGRAMS_VAR: &[u8] = b"PROGRAMS";

/// What the shell asks `login` to do, as its exit status.
pub mod shell_exit {
    pub const LOGOUT: i32 = 0;
    pub const CHANGE_PASSWORD: i32 = 10;
    pub const ADD_USER: i32 = 11;
    pub const POWER_OFF: i32 = 12;
}

pub const MAX_FILE_NAME: usize = 64;

/// How the disk is divided. Volume 0 holds the accounts, and each user has one
/// of the others.
pub mod layout {
    pub const MAX_USERS: u32 = 8;
    pub const VOLUMES: u32 = MAX_USERS + 1;
    const ACCOUNT_SECTORS: u64 = 128;
    const USER_SECTORS: u64 = 4224;

    /// First sector and length of a volume.
    pub const fn volume(index: u32) -> (u64, u64) {
        if index == 0 {
            (0, ACCOUNT_SECTORS)
        } else {
            (
                ACCOUNT_SECTORS + (index as u64 - 1) * USER_SECTORS,
                USER_SECTORS,
            )
        }
    }

    pub const DISK_SECTORS: u64 = {
        let (start, len) = volume(VOLUMES - 1);
        start + len
    };
}
