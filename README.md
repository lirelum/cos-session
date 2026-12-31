# cos-session

Console, login manager, shell and encrypted user files for Capability OS, written
against [`cos-sdk`](https://github.com/lirelum/cos-sdk/blob/main/README.md). Run `just run-login` in
[cos-system](https://github.com/lirelum/cos-system/blob/main/README.md#build-and-boot) to boot the login image.

On first boot, create a user and sign in. Try `ls`, `logout` to switch
users or `poweroff` to shut down. Accounts and files persist in
`cos-system/build/login/disk.img`. **Running `just clean` in `cos-system`
deletes that disk.**

| Crate | Contents |
| --- | --- |
| [`login`](crates/login/src/main.rs) | Accounts, passwords and sessions |
| [`shell`](crates/shell/src/main.rs) | Commands, running programs, redirection |
| [`vault`](crates/vault/src/main.rs) | One user's decrypted files and key |
| [`volumes`](crates/volumes/src/main.rs) | Division of the disk |
| [`console`](crates/console/src/main.rs) | Line editing, hidden input, Ctrl-C |
| [`session-crypto`](crates/session-crypto/src/lib.rs) | Argon2id and XChaCha20-Poly1305 |
| [`session-proto`](crates/session-proto/src/lib.rs) | Bindings and capability slots that the programs share |
| [`tools`](crates/tools/src) | Small programs to run from the shell |

## Build

Install Git, rustup and GNU Make. The [Makefile](Makefile) fetches the
pinned SDK and Rust IDL compiler into `deps/` as needed. Cargo fetches Rust
dependencies, including `cos-store`. Plain `make` runs setup only.

```sh
make all        # every program, as build/<name>.elf
make test       # binding drift, host tests, then every program
make codegen    # regenerate bindings after editing idl/
```

In `cos-system`, run `just test-login` for the [QEMU login scenarios](https://github.com/lirelum/cos-system/blob/main/tests/login/test_login.py).
The tests use their own disks.
