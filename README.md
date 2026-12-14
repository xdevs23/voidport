# voidport

A network filesystem for sharing host directories with virtual machines.

- Dynamic per-path rules (`rw`, `ro`, `immutable`, `hidden`) checked on every operation and updated live while mounted.
- Transports over TCP, Unix sockets, vsock, and virtio (`vhost-user`, with optional DAX shared memory and restart-safe devices via `voidport-keeper`).
- FUSE client (`voidport`) and Linux kernel module (`voidport.ko`), with host leases, delegations, cross-mount `fcntl`/`flock` locks, and live share subscriptions (`voidport subscribe`, `voidport-mount-manager`).
- Full documentation is in `--help` and the man pages (`man voidportd`, `man voidport`, `man voidport-ctl`, `man voidport-keeper`).

## Quickstart

Build the programs and manual pages (or `.#kernel-module` for `voidport.ko`):

```console
$ nix build
```

Share a host directory over TCP, Unix socket (`--unix`), or vsock (`--vsock`):

```console
$ voidportd share /srv/shared/project --addr 0.0.0.0:9000
```

Mount the namespace inside the guest:

```console
$ voidport mount voidport://10.0.2.2:9000/@share /mnt/share
```

With `voidport.ko` loaded, `voidport mount` and `mount -t voidport` mount through the kernel module (TCP, Unix, or `voidport+virtio://voidport-0/@share`).

Change rules on a running server:

```console
$ voidport-ctl rule add share /docs --mode ro --target /srv/shared/docs
$ voidport-ctl rule add share /secrets --mode hidden
$ voidport-ctl rule remove share /docs
```

## Security

Every namespace uses `auth = "none"` and sends unencrypted traffic. Bind TCP listeners to interfaces reachable only by virtual machines, set `cid` on vsock listeners when restricting to one VM, and restrict access to the mode `0600` control, Unix, and vhost-user sockets.

## License

The source contains the full text of each license, in a file named after the SPDX identifier of the license.

| Component | License |
|---|---|
| `voidportd`, `voidport-rules` | AGPL-3.0-only |
| `voidport-proto`, `voidport-session`, `voidport-mount-abi` | MIT |
| the kernel module `voidport.ko` and its udev rule, the crates `voidport-kernel-options` and `mapping-test`, and the build, tests and tooling of the module, the kernel ladder included | GPL-2.0-only |
| every other crate and file | GPL-3.0-only |
