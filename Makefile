export PATH := $(HOME)/.cargo/bin:$(PATH)

BUILD_DIR   ?= $(CURDIR)/build
COS_IDL     ?= $(CURDIR)/../cos-idl
COS_SDK     := $(CURDIR)/../cos-sdk
TOOLCHAIN   := $(shell sed -n 's/^channel = "\(.*\)"/\1/p' $(CURDIR)/rust-toolchain.toml)
HOST_TRIPLE := $(shell rustc -vV | sed -n 's/^host: //p')

.PHONY: all test test-rust codegen codegen-check

# Every program lands in BUILD_DIR as <name>.elf.
all:
	cargo build --release --bins \
		--target-dir $(BUILD_DIR)/session-target --artifact-dir $(BUILD_DIR)

test: codegen-check test-rust all

host_test = (cd /tmp && RUSTUP_TOOLCHAIN=$(TOOLCHAIN) cargo test --lib \
	--manifest-path $(CURDIR)/crates/$(1)/Cargo.toml \
	--target $(HOST_TRIPLE) --target-dir $(BUILD_DIR)/session-host-target)

test-rust:
	$(call host_test,console)
	$(call host_test,session-crypto)
	$(call host_test,vault)
	$(call host_test,login)

# Build the host compiler from its own directory to avoid the bare-metal target.
cos_idl = (cd $(COS_IDL) && cargo build --quiet) && \
	$(COS_IDL)/target/debug/cos-idl $(1) --include $(COS_SDK)/idl \
		--rust crates/session-proto/src/generated.rs idl/apps/session.cos

codegen:
	$(call cos_idl)

codegen-check:
	$(call cos_idl,--check)
