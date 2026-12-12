# SPDX-License-Identifier: GPL-2.0
voidport-bindgen-skip-c-flags := -mno-fp-ret-in-387 -mpreferred-stack-boundary=% \
	-mskip-rax-setup -mgeneral-regs-only -msign-return-address=% \
	-mindirect-branch=thunk-extern -mindirect-branch-register \
	-mfunction-return=thunk-extern -mrecord-mcount -mabi=lp64 \
	-mindirect-branch-cs-prefix -mstack-protector-guard% -mtraceback=no \
	-mno-pointers-to-nested-functions -mno-string \
	-mno-strict-align -mstrict-align -mdirect-extern-access \
	-mexplicit-relocs -mno-check-zero-division \
	-fconserve-stack -falign-jumps=% -falign-loops=% \
	-femit-struct-debug-baseonly -fno-ipa-cp-clone -fno-ipa-sra \
	-fno-partial-inlining -fplugin-arg-arm_ssp_per_task_plugin-% \
	-fno-reorder-blocks -fno-allow-store-data-races -fasan-shadow-offset=% \
	-fzero-call-used-regs=% -fno-stack-clash-protection \
	-fno-inline-functions-called-once -fsanitize=bounds-strict \
	-fstrict-flex-arrays=% -fmin-function-alignment=% \
	-fzero-init-padding-bits=% -mno-fdpic \
	-fdiagnostics-show-context -fdiagnostics-show-context=% \
	--param=% --param asan-% -fno-isolate-erroneous-paths-dereference \
	-ffixed-r2 -mmultiple -mno-readonly-in-sdata

voidport-bindgen-flags = $(filter-out $(voidport-bindgen-skip-c-flags) -Wp$(comma)-MMD$(comma)%, \
	$(c_flags)) -fno-builtin -D__BINDGEN__

voidport-bindgen = $(BINDGEN) $(srctree)/include/linux/$(1) --use-core \
	--ctypes-prefix kernel::ffi --rust-target 1.85 --formatter none \
	--no-layout-tests --no-debug '.*' --no-recursive-allowlist \
	--clang-macro-fallback --clang-macro-fallback-build-dir $(obj) \
	$(2) -o $@ -- $(voidport-bindgen-flags) $(addprefix -include ,$(3))

quiet_cmd_voidport_bindgen = BINDGEN $@
      cmd_voidport_bindgen = $(call voidport-bindgen,fs.h, \
	--with-derive-custom-struct '.*=MaybeZeroable' \
	--allowlist-type 'sockaddr_in|in_addr|sockaddr_un|sockptr_t|virtio_driver|virtio_device_id|virtio_device|virtio_config_ops|virtio_shm_region|virtio_map|vringh_config_ops|virtio_map_ops|vduse_vq_group|irq_affinity|virtqueue|virtqueue_info|vq_callback_t|virtio_fs_config|__u8|__u32|__le32|fs_struct|net|proc_ns_operations|netns_.*|net_generic|ref_tracker_dir|uevent_sock|in_ifaddr|in_device|__be32|netdevice_tracker|ref_tracker|ip_mc_list|timer_list|neigh_parms|ipv4_devconf|fs_context|fs_context_operations|fs_context_purpose|fs_context_phase|p_log|fc_log|fs_parameter|fs_parameter_spec|fs_parse_result|fs_value_type|fs_param_type|kstatfs|xattr_handler|file_lock|file_lock_core|file_lock_operations|lock_manager_operations|nfs_lock_info|nfs4_lock_info|nlm_lockowner|nfs4_lock_state' \
	--opaque-type 'vringh_config_ops|virtio_map_ops|vduse_vq_group|netns_.*|net_generic|ref_tracker_dir|uevent_sock|ref_tracker|ip_mc_list|timer_list|neigh_parms|ipv4_devconf' \
	--allowlist-function 'in4_pton|in6_pton|register_inetaddr_notifier|unregister_inetaddr_notifier|register_netdevice_notifier_net|unregister_netdevice_notifier_net|dev_get_by_name_rcu|tcp_sock_set_nodelay|sk_net_refcnt_upgrade|do_sock_getsockopt|get_net_ns|__register_virtio_driver|unregister_virtio_driver|virtio_reset_device|virtqueue_add_sgs|virtqueue_kick_prepare|virtqueue_notify|virtqueue_get_buf|virtqueue_disable_cb|virtqueue_enable_cb|virtqueue_detach_unused_buf|virtqueue_get_vring_size|virtio_check_driver_offered_feature|memremap|memunmap|__fs_parse|get_tree_nodev|logfc|fs_param_is_u32|fs_param_is_string|posix_acl_from_xattr|posix_acl_to_xattr|posix_acl_update_mode|vmf_insert_pfn|unmap_mapping_range|fault_in_iov_iter_writeable' \
	--allowlist-var 'userspace_init_fs|UNIX_PATH_MAX|SOL_SOCKET|SO_RCVBUF|VIRTIO_ID_FS|VIRTIO_DEV_ANY_ID|VIRTIO_CONFIG_S_DRIVER_OK|VIRTIO_TRANSPORT_F_START|VIRTIO_FEATURES_BITS|VIRTIO_RING_F_INDIRECT_DESC|VIRTIO_FS_SHMCAP_ID_CACHE|GFP_NOIO|MEMREMAP_WB|PMD_SHIFT|XATTR_CREATE|XATTR_REPLACE|XATTR_NAME_POSIX_ACL_.*|ACL_TYPE_ACCESS|ACL_TYPE_DEFAULT|FL_SLEEP|LOOKUP_RCU|SB_RDONLY|SB_POSIXACL|SB_SYNCHRONOUS|FMODE_OPENED|FMODE_CREATED|FMODE_CAN_ODIRECT|FOP_DONTCACHE|FGP_LOCK|FGP_CREAT|IOCB_DSYNC|IOCB_SYNC', \
	linux/filelock.h linux/fs_context.h linux/fs_parser.h linux/fs_struct.h \
	linux/in.h linux/inet.h linux/inetdevice.h linux/io.h linux/mm.h \
	linux/mod_devicetable.h linux/namei.h linux/netdevice.h linux/pagemap.h \
	linux/posix_acl.h linux/posix_acl_xattr.h linux/proc_ns.h linux/statfs.h \
	linux/tcp.h linux/uio.h linux/un.h linux/virtio.h linux/virtio_config.h \
	linux/xattr.h net/sock.h \
	uapi/linux/virtio_fs.h uapi/linux/virtio_ids.h uapi/linux/virtio_ring.h)

$(obj)/bindings_generated.rs: FORCE
	$(call if_changed,voidport_bindgen)

export VOIDPORT_BINDINGS = $(abspath $(obj)/bindings_generated.rs)
targets += bindings_generated.rs
clean-files += bindings_generated.rs

$(obj)/voidport_bindings.o: private crate_flags = --edition=2021 --cap-lints allow \
	--extern kernel --extern pin_init
$(obj)/voidport_bindings.o: $(src)/../transport/voidport_bindings.rs $(obj)/bindings_generated.rs FORCE
	$(call if_changed,rustc_crate)
