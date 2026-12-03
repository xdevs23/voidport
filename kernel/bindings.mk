# SPDX-License-Identifier: GPL-2.0
quiet_cmd_voidport_vfs_bindgen = BINDGEN $@
      cmd_voidport_vfs_bindgen = $(call voidport-bindgen,fs.h, \
	--allowlist-type 'fs_context|fs_context_operations|fs_context_purpose|fs_context_phase|p_log|fc_log|fs_parameter|fs_parameter_spec|fs_parse_result|fs_value_type|fs_param_type|kstatfs|xattr_handler|file_lock|file_lock_core|file_lock_operations|lock_manager_operations|nfs_lock_info|nfs4_lock_info|nlm_lockowner|nfs4_lock_state|fs_struct' \
	--allowlist-function '__fs_parse|get_tree_nodev|logfc|fs_param_is_u32|fs_param_is_string|posix_acl_from_xattr|posix_acl_to_xattr|posix_acl_update_mode|vmf_insert_pfn|unmap_mapping_range|fault_in_iov_iter_writeable' \
	--allowlist-var 'XATTR_CREATE|XATTR_REPLACE|XATTR_NAME_POSIX_ACL_.*|ACL_TYPE_ACCESS|ACL_TYPE_DEFAULT|FL_SLEEP|LOOKUP_RCU|SB_RDONLY|SB_POSIXACL|SB_SYNCHRONOUS|FMODE_OPENED|FMODE_CREATED|FMODE_CAN_ODIRECT|FOP_DONTCACHE|FGP_LOCK|FGP_CREAT|IOCB_DSYNC|IOCB_SYNC', \
	linux/filelock.h linux/fs_context.h linux/fs_parser.h linux/fs_struct.h linux/mm.h \
	linux/namei.h linux/pagemap.h linux/posix_acl.h linux/posix_acl_xattr.h \
	linux/statfs.h linux/uio.h linux/xattr.h)

$(obj)/vfs_generated.rs: FORCE
	$(call if_changed,voidport_vfs_bindgen)

# The generated source lives in the object directory, including for O= builds.
export VOIDPORT_VFS_BINDINGS = $(abspath $(obj)/vfs_generated.rs)
targets += vfs_generated.rs voidport_vfs_bindings.o
clean-files += vfs_generated.rs libvoidport_vfs_bindings.rlib \
	       libvoidport_vfs_bindings.rmeta

# The generated bindings are a crate of their own, compiled with a lint cap so
# that the cap does not apply to the hand-written crates.
$(obj)/voidport_vfs_bindings.o: private crate_flags = --edition=2021 --cap-lints allow \
	--extern kernel --extern pin_init
$(obj)/voidport_vfs_bindings.o: $(src)/vfs_bindings.rs $(obj)/vfs_generated.rs FORCE
	$(call if_changed,rustc_crate)
