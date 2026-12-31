export PATH := $(HOME)/.cargo/bin:$(PATH)

BUILD_DIR   ?= $(CURDIR)/build
DEPS_DIR    := $(CURDIR)/deps
COS_IDL_REPO := https://github.com/lirelum/cos-idl.git
COS_IDL_REV  := 6380eb570e7134a4dfda4443a0d07bb8cccb675c
COS_SDK_REPO := https://github.com/lirelum/cos-sdk.git
COS_SDK_REV  := b67b28177e2df7b62e293da6c0c786f06f071671
COS_IDL     ?= $(DEPS_DIR)/cos-idl
COS_SDK     ?= $(DEPS_DIR)/cos-sdk
TOOLCHAIN   := $(shell sed -n 's/^channel = "\(.*\)"/\1/p' $(CURDIR)/rust-toolchain.toml)
HOST_TRIPLE := $(shell rustc -vV | sed -n 's/^host: //p')

.PHONY: all setup test test-rust codegen codegen-check

setup: $(DEPS_DIR)/cos-idl $(DEPS_DIR)/cos-sdk

$(DEPS_DIR)/cos-idl:
	mkdir -p $(DEPS_DIR)
	git clone $(COS_IDL_REPO) $@
	git -C $@ checkout $(COS_IDL_REV)

$(DEPS_DIR)/cos-sdk:
	mkdir -p $(DEPS_DIR)
	git clone $(COS_SDK_REPO) $@
	git -C $@ checkout $(COS_SDK_REV)

ensure_sdk = if [ ! -d "$(COS_SDK)" ]; then \
	mkdir -p "$(dir $(COS_SDK))" && \
	git clone "$(COS_SDK_REPO)" "$(COS_SDK)" && \
	git -C "$(COS_SDK)" checkout "$(COS_SDK_REV)"; \
fi

ensure_idl = if [ ! -d "$(COS_IDL)" ]; then \
	mkdir -p "$(dir $(COS_IDL))" && \
	git clone "$(COS_IDL_REPO)" "$(COS_IDL)" && \
	git -C "$(COS_IDL)" checkout "$(COS_IDL_REV)"; \
fi

# Every program lands in BUILD_DIR as <name>.elf.
all:
	@$(call ensure_sdk)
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
cos_idl = $(call ensure_idl) && $(call ensure_sdk) && \
	(cd $(COS_IDL) && cargo build --quiet) && \
	$(COS_IDL)/target/debug/cos-idl $(1) --include $(COS_SDK)/idl \
		--rust crates/session-proto/src/generated.rs idl/apps/session.cos

codegen:
	$(call cos_idl)

codegen-check:
	$(call cos_idl,--check)
