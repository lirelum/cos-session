# cos-session

Console, login manager, shell and encrypted user files for Capability OS, written
against [`cos-sdk`](../cos-sdk/README.md). To try them, run `make run-login` in
`capability-os`. [Login](../capability-os/docs/login.md) explains the design and
what it protects.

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

Keep `cos-sdk`, `cos-idl` and `cos-examples` checked out beside this repository.

```sh
make            # every program, as build/<name>.elf
make test       # binding drift, host tests, then every program
make codegen    # regenerate bindings after editing idl/
```
