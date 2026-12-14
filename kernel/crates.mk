# SPDX-License-Identifier: GPL-2.0
# kbuild compiles one .rs per .o and offers the compiler only `--extern
# kernel --extern pin_init`. Each external crate therefore gets a rule that
# emits, from one invocation, the .o linked into the module (without it modpost
# reports undefined items), the .rlib for `--extern` and the .rmeta for the
# `-L` search. One invocation has the symbol names of the metadata and of the
# object in agreement.

# `--extern name=path` names direct dependencies only. Transitive crates, such
# as `zerocopy` and its `zerocopy_derive` proc macro, are found only by
# searching the `-L` directories, and a missing one is reported under the name
# of whichever crate was asked for first.
procmacro_deps := $(VOIDPORT_PROCMACRO_DIR)/deps
zerocopy_derive := $(VOIDPORT_PROCMACRO_DIR)/libzerocopy_derive.so

# `zerocopy` is named as well as searched for, because a module that builds a
# request body constructs the byte-order integers of the wire crate by their
# crate path. A distinct crate name lets the zerocopy of the kernel coexist with
# the locked version of the workspace.
voidport-crates := voidport_transport voidport_bindings voidport_session voidport_proto voidport_zerocopy voidport_mount_abi
voidport-crate-objs := $(addsuffix .o,$(voidport-crates))
voidport-extern-name = $(if $(filter voidport_zerocopy,$(1)),wire_zerocopy,$(1))
voidport-crate-externs := \
	$(foreach crate,$(voidport-crates),--extern $(call voidport-extern-name,$(crate))=$(obj)/lib$(crate).rlib) \
	-L$(obj) -L$(procmacro_deps)

# `$(rust_flags)` already resolves `--cfg MODULE` and the config cfgs. The
# sysroot pair and the crate type are kept by kbuild in `cmd_rustc_o_rs`, so
# they are restated. The edition is filtered out because rustc rejects
# `--edition` twice.
crate_rustflags = \
	$(filter-out --edition=2021,$(rust_flags)) \
	-Zunstable-options --sysroot=/dev/null \
	-L$(objtree)/rust -L$(obj) -L$(procmacro_deps) \
	--crate-type rlib

crate_stem = $(basename $(notdir $@))

crate_compiler = $(RUSTC)
quiet_cmd_rustc_crate = RUSTC L $@
      cmd_rustc_crate = $(crate_compiler) $(crate_rustflags) $(crate_flags) \
	--crate-name $(crate_stem) \
	--emit=obj=$@ \
	--emit=link=$(obj)/lib$(crate_stem).rlib \
	--emit=metadata=$(obj)/lib$(crate_stem).rmeta \
	$< $(cmd_objtool)

# `rust/Makefile` builds the `core` of the kernel with `--cfg no_fp_fmt_parse`,
# which removes `Display` and `Debug` for `f32` and `f64`, and an out-of-tree
# build does not inherit the cfg. zerocopy declares the same cfg to drop those
# impls for its `F32` and `F64` types, and fails without it.
$(obj)/voidport_zerocopy.o: private crate_flags = \
	--edition=2021 \
	--cfg 'feature="derive"' \
	--cfg 'feature="simd"' \
	--cfg no_fp_fmt_parse \
	--extern zerocopy_derive=$(zerocopy_derive) \
	-Aunexpected_cfgs -Amissing_docs -Aunreachable_pub
$(obj)/voidport_zerocopy.o: $(VOIDPORT_ZEROCOPY_SRC)/src/lib.rs FORCE
	$(call if_changed,rustc_crate)

# `rust_common_flags` sets `-Dnon_ascii_idents`. The zerocopy derive expands to
# an enum with a non-ASCII name per field, so the deny fires once per wire
# struct field and points at an ASCII field name. The wire, session and mount
# option crates are workspace crates, so the kernel's `-Wmissing_docs` does not
# apply to them.
$(obj)/voidport_proto.o: private crate_flags = \
	--edition=2024 \
	-Anon_ascii_idents -Amissing_docs \
	--extern zerocopy=$(obj)/libvoidport_zerocopy.rlib
$(obj)/voidport_proto.o: $(VOIDPORT_PROTO_SRC)/src/lib.rs $(obj)/voidport_zerocopy.o FORCE
	$(call if_changed,rustc_crate)

$(obj)/voidport_session.o: private crate_flags = \
	--edition=2024 -Amissing_docs \
	--extern voidport_proto=$(obj)/libvoidport_proto.rlib
$(obj)/voidport_session.o: $(VOIDPORT_SESSION_SRC)/src/lib.rs $(obj)/voidport_proto.o FORCE
	$(call if_changed,rustc_crate)

$(obj)/voidport_mount_abi.o: private crate_flags = --edition=2024 -Amissing_docs
$(obj)/voidport_mount_abi.o: $(VOIDPORT_MOUNT_ABI_SRC)/src/lib.rs FORCE
	$(call if_changed,rustc_crate)

$(obj)/voidport_transport.o: private crate_compiler = $(RUSTC_OR_CLIPPY)
$(obj)/voidport_transport.o: private crate_flags = --edition=2021 -Amissing_docs \
	--extern kernel --extern pin_init \
	--extern voidport_bindings=$(obj)/libvoidport_bindings.rlib \
	--extern voidport_proto=$(obj)/libvoidport_proto.rlib \
	--extern voidport_session=$(obj)/libvoidport_session.rlib
transport-sources := $(addprefix $(src)/../transport/,alloc_tag.rs clock.rs dial_failure.rs errno.rs \
	handshake.rs network.rs pages.rs part.rs socket.rs thread.rs virtio.rs \
	virtio/chain.rs virtio/fair.rs virtio/queue.rs virtio/shm.rs virtio/shm/free_blocks.rs \
	virtio/vdev.rs wire.rs workqueue.rs \
	compound_head.rs task.rs)
$(obj)/voidport_transport.o: $(src)/../transport/voidport_transport.rs $(obj)/voidport_session.o $(obj)/voidport_bindings.o $(transport-sources) FORCE
	$(call if_changed,rustc_crate)

targets += $(voidport-crate-objs)
clean-files += $(foreach crate,$(voidport-crates),lib$(crate).rlib lib$(crate).rmeta)
