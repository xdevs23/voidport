#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check an immutable mount of the kernel module against a server in the guest.

The server shares a tree under an immutable rule beside a writable one, and
under a writable rule of another path. The mount must be refused where the
writable rule reaches beneath the mounted path, and must be read-only where it
opens. It must answer a repeated stat, a repeated lookup of a missing name and
a repeated read of an extended attribute, present or missing, and of any
number of missing ones, without asking the server again. Mounted as the lower
layer of an overlay, it must serve reads, copy-ups, new files and removals in
the overlay while the shared tree stays as it was. A write and an extended
attribute set through the writable rule of the same files must show in the
mount. A change of the rules ends its session, and the mount must open another
immutable one, read-only, that asks the server again for what the last one
kept. A writable rule beneath the mounted path refuses that session, and the
mount then serves nothing it kept, also where the server grants no window of
leases.
"""

import argparse
import contextlib
import dataclasses
import errno
import importlib.util
import json
import os
from pathlib import Path
import subprocess


def helper(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


speed = helper("speed-guest")
grants = helper("grants-guest")

NAMESPACE = grants.NAMESPACE
ROOT = Path("/immutable")
TREE = ROOT / "tree"
SCRATCH = ROOT / "scratch"
# A writable rule of the namespace path ALIAS shares the tree as well.
ALIAS = Path("/alias")
MOUNTPOINT = Path("/mnt/immutable")
ALIAS_MOUNTPOINT = Path("/mnt/alias")
OVERLAY = Path("/overlay")
ORIGIN = "user.origin"
# Distinct names of extended attributes that no file has.
MISSING_XATTRS = 512
# The break time of the leases of the host, at which the server grants no
# window, so the mount keeps no window open either.
NO_LEASE_BREAK = "0"
LEASE_BREAK_TIME = Path("/proc/sys/fs/lease-break-time")
CASES = ("immutable-mount", "immutable-cache", "immutable-xattr-names", "immutable-overlay",
         "immutable-shared-inode", "immutable-reconnect", "immutable-downgrade",
         "immutable-downgrade-unwindowed")


@dataclasses.dataclass(frozen=True)
class Served:
    """What `grants.served` reads of a run: the shared tree, the directory of
    the state of the server and the endpoint it listens on."""

    tree: Path
    state: Path
    server: speed.Endpoint


class Refused(Exception):
    """The mount did what an immutable mount must not."""


@dataclasses.dataclass(frozen=True)
class Sessions:
    """The ids of the sessions the server serves, as `voidport-ctl --json
    session list` reports them."""

    ids: frozenset[int]

    @classmethod
    def read(cls, response):
        return cls(frozenset(session["id"] for session in response["result"]["sessions"]))


@dataclasses.dataclass(frozen=True)
class Opcodes:
    """The requests of the opcodes `names` sent so far, as the census counts
    them."""

    names: tuple[str, ...]
    sent: int

    @classmethod
    def read(cls, census, names):
        counted = census.running().requests_by_opcode
        return cls(names, sum(counted.get(name, 0) for name in names))

    def since(self, census):
        return Opcodes.read(census, self.names).sent - self.sent


def lay_tree():
    ROOT.mkdir(parents=True)
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", str(ROOT)], check=True)
    (TREE / "dir").mkdir(parents=True)
    SCRATCH.mkdir()
    (TREE / "file").write_bytes(b"lower")
    (TREE / "dir" / "nested").write_bytes(b"nested")
    (TREE / "later").write_bytes(b"later")
    (TREE / "shared").write_bytes(b"before")
    (TREE / "untouched").write_bytes(b"untouched")
    os.setxattr(TREE / "file", ORIGIN, b"host")
    os.setxattr(TREE / "shared", ORIGIN, b"host")


def ctl(program, served, *arguments):
    subprocess.run([program, "--socket", str(served.state / "control.sock"), *arguments],
                   check=True)


def sessions(program, served):
    listed = subprocess.run([program, "--socket", str(served.state / "control.sock"), "--json",
                             "session", "list"], check=True, stdout=subprocess.PIPE).stdout
    return Sessions.read(json.loads(listed))


def rules(program, served):
    """The tree is immutable, the scratch directory beside it writable, and the
    tree writable as well through the path of the alias."""
    ctl(program, served, "rule", "remove", NAMESPACE, str(TREE))
    ctl(program, served, "rule", "add", NAMESPACE, str(TREE), "--immutable",
        "--target", str(TREE))
    ctl(program, served, "rule", "add", NAMESPACE, str(SCRATCH), "--mode", "rw",
        "--target", str(SCRATCH))
    ctl(program, served, "rule", "add", NAMESPACE, str(ALIAS), "--mode", "rw",
        "--target", str(TREE))


def mount_options(endpoint, path):
    return f"immutable,addr={endpoint.host},port={endpoint.port},path={path}"


@contextlib.contextmanager
def mounted(endpoint, mountpoint=MOUNTPOINT, options=None):
    mountpoint.mkdir(parents=True, exist_ok=True)
    subprocess.run(["mount", "-t", "voidport", NAMESPACE, str(mountpoint),
                    "-o", options or mount_options(endpoint, TREE)], check=True)
    try:
        yield
    finally:
        subprocess.run(["umount", str(mountpoint)], check=True)


def refused(command):
    return subprocess.run(command, stderr=subprocess.DEVNULL).returncode != 0


def mount_is_immutable(endpoint, findmnt):
    elsewhere = Path("/mnt/refused")
    elsewhere.mkdir(parents=True)
    if not refused(["mount", "-t", "voidport", NAMESPACE, str(elsewhere),
                    "-o", mount_options(endpoint, "/")]):
        raise Refused("a mount of the namespace root, beneath which a rule is writable, opened")
    if (kind := grants.filesystem(findmnt, MOUNTPOINT)) != "voidport":
        raise Refused(f"the mount is of type {kind}")
    if not os.statvfs(MOUNTPOINT).f_flag & os.ST_RDONLY:
        raise Refused("the mount is writable")
    if not refused(["mount", "-o", "remount,rw", str(MOUNTPOINT)]):
        raise Refused("a remount made the mount writable")
    try:
        (MOUNTPOINT / "new").write_bytes(b"new")
    except OSError as error:
        return error.errno == errno.EROFS
    return False


# What a lookup, a stat and a read of extended attributes ask the server.
NAMES = ("lookup",)
ATTRIBUTES = ("lookup", "getattr")
XATTRS = ("lookup", "getxattr", "listxattr")


def answered_by_the_guest(census, ask, opcodes):
    """Asks once, and then again repeatedly, and raises `grants.Uncached`
    where a repeat sent the server a request of `opcodes`."""
    ask()
    sent = Opcodes.read(census, opcodes)
    for _ in range(grants.REPEATS):
        ask()
    if (asked := sent.since(census)) != 0:
        raise grants.Uncached(f"{ask.__name__} asked the server {asked} times")
    return True


def missing(name):
    def stat_missing():
        try:
            os.stat(MOUNTPOINT / name)
        except FileNotFoundError:
            return
        raise Refused(f"{name} resolves")
    return stat_missing


def xattr_missing(name):
    def read_missing():
        try:
            os.getxattr(MOUNTPOINT / "file", name)
        except OSError as error:
            if error.errno == errno.ENODATA:
                return
            raise
        raise Refused(f"{name} reads")
    return read_missing


def cached(census):
    def stat_file():
        os.stat(MOUNTPOINT / "dir" / "nested")

    def read_origin():
        if os.getxattr(MOUNTPOINT / "file", ORIGIN) != b"host":
            raise Refused(f"{ORIGIN} reads otherwise")

    return all(answered_by_the_guest(census, ask, opcodes) for ask, opcodes in (
        (stat_file, ATTRIBUTES), (missing("absent"), NAMES), (read_origin, XATTRS),
        (xattr_missing("user.absent"), XATTRS)))


def xattr_names_missing(census):
    """Once the mount listed the attributes of a file, a name the list does
    not have is missing without a request, however many such names are
    asked for."""
    os.getxattr(MOUNTPOINT / "file", ORIGIN)
    sent = Opcodes.read(census, XATTRS)
    for index in range(MISSING_XATTRS):
        xattr_missing(f"user.missing-{index}")()
    if (asked := sent.since(census)) != 0:
        raise grants.Uncached(f"{MISSING_XATTRS} missing names asked the server {asked} times")
    return True


def shared_inode(endpoint):
    """The alias mounts the same files writable. What a write and a set
    attribute change through it shows in the immutable mount, which read and
    kept the file before."""
    shared = MOUNTPOINT / "shared"
    if shared.read_bytes() != b"before" or os.getxattr(shared, ORIGIN) != b"host":
        raise Refused("the shared file reads otherwise before the change")
    os.stat(shared)
    with mounted(endpoint, ALIAS_MOUNTPOINT,
                 f"addr={endpoint.host},port={endpoint.port},path={ALIAS}"):
        aliased = ALIAS_MOUNTPOINT / "shared"
        # The same size, so only a recall of the pages shows the new bytes.
        aliased.write_bytes(b"BEFORE")
        os.setxattr(aliased, ORIGIN, b"alias")
    if (read := shared.read_bytes()) != b"BEFORE":
        raise Refused(f"the immutable mount reads {read!r} after a write through the alias")
    if (origin := os.getxattr(shared, ORIGIN)) != b"alias":
        raise Refused(f"the immutable mount reads {ORIGIN} {origin!r} after the alias set it")
    return True


def overlaid():
    """The mount is the lower layer of an overlay whose upper layer is a
    tmpfs."""
    OVERLAY.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", str(OVERLAY)], check=True)
    upper, work, merged = (OVERLAY / name for name in ("upper", "work", "merged"))
    for directory in (upper, work, merged):
        directory.mkdir()
    subprocess.run(["mount", "-t", "overlay", "overlay", str(merged), "-o",
                    f"lowerdir={MOUNTPOINT},upperdir={upper},workdir={work}"], check=True)
    try:
        read = ((merged / "file").read_bytes() == b"lower"
                and (merged / "dir" / "nested").read_bytes() == b"nested")
        (merged / "file").write_bytes(b"copied up")
        (merged / "added").write_bytes(b"added")
        (merged / "dir" / "nested").unlink()
        (merged / "dir" / "made").mkdir()
        changed = ((merged / "file").read_bytes() == b"copied up"
                   and not (merged / "dir" / "nested").exists()
                   and sorted(os.listdir(merged / "dir")) == ["made"])
    finally:
        subprocess.run(["umount", str(merged)], check=True)
    unchanged = ((TREE / "file").read_bytes() == b"lower"
                 and (MOUNTPOINT / "file").read_bytes() == b"lower"
                 and (MOUNTPOINT / "dir" / "nested").read_bytes() == b"nested"
                 and not (TREE / "added").exists())
    return read and changed and unchanged


def reconnected(program, served, census):
    """A rule added elsewhere in the namespace ends the session of the mount.
    The read of a name the mount never looked up needs the server, so it
    waits for the session the mount opens again, which must be immutable as
    well. A name the last session granted is asked of the server again."""
    nested = MOUNTPOINT / "dir" / "nested"
    answered_by_the_guest(census, lambda: os.stat(nested), ATTRIBUTES)
    before = sessions(program, served).ids
    if not before:
        raise Refused("no session serves the mount")
    ctl(program, served, "rule", "add", NAMESPACE, "/elsewhere", "--mode", "ro",
        "--target", str(SCRATCH))
    if (MOUNTPOINT / "later").read_bytes() != b"later":
        raise Refused("the mount reads otherwise after the rule change")
    if not sessions(program, served).ids - before:
        raise Refused("the rule change left the immutable session open")
    if not os.statvfs(MOUNTPOINT).f_flag & os.ST_RDONLY:
        raise Refused("the mount is writable after the reconnect")
    sent = Opcodes.read(census, ATTRIBUTES)
    os.stat(nested)
    if sent.since(census) == 0:
        raise Refused("the mount kept a name of the ended session")
    return nested.read_bytes() == b"nested"


def downgraded(program, served):
    """A writable rule beneath the mounted path ends the session of the mount,
    and the server refuses the immutable session the mount asks for again.
    The read of a name the mount never looked up fails, and so does the stat
    of a name the mount kept."""
    nested = MOUNTPOINT / "dir" / "nested"
    for _ in range(grants.REPEATS):
        os.stat(nested)
    ctl(program, served, "rule", "add", NAMESPACE, str(TREE / "dir"), "--mode", "rw",
        "--target", str(TREE / "dir"))
    for path in (MOUNTPOINT / "untouched", nested):
        try:
            os.stat(path)
        except OSError:
            continue
        raise Refused(f"{path} resolves while the server refuses the session")
    return True


@contextlib.contextmanager
def loaded(module):
    subprocess.run(["insmod", module], check=True)
    try:
        yield
    finally:
        subprocess.run(["rmmod", "voidport"], check=True)


@contextlib.contextmanager
def lease_break_time(seconds):
    before = LEASE_BREAK_TIME.read_text()
    LEASE_BREAK_TIME.write_text(seconds)
    try:
        yield
    finally:
        LEASE_BREAK_TIME.write_text(before)


def unwindowed(args):
    """A server that grants no window of leases, whose session a downgrade
    ends as well. What the mount kept holds no longer than the session."""
    served = Served(TREE, Path("/run/voidport-unwindowed"), speed.Endpoint("127.0.0.1", 7174))
    with contextlib.ExitStack() as running:
        running.enter_context(lease_break_time(NO_LEASE_BREAK))
        running.enter_context(loaded(args.module))
        running.enter_context(grants.served(program=args.server, unshare=args.unshare,
                                            run=served))
        rules(args.ctl, served)
        running.enter_context(mounted(served.server))
        return downgraded(args.ctl, served)


def outcome(case, check):
    try:
        return check()
    except (OSError, Refused, grants.Uncached, subprocess.CalledProcessError) as error:
        print(f"voidport immutable: {case}: {error}", flush=True)
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--ctl", required=True, help="voidport-ctl")
    parser.add_argument("--module", required=True,
                        help="the kernel module, which the run loads and unloads")
    parser.add_argument("--census", required=True, help="voidport-wire-census")
    parser.add_argument("--unshare", required=True)
    parser.add_argument("--findmnt", required=True)
    args = parser.parse_args()
    served = Served(TREE, Path("/run/voidport-immutable"), speed.Endpoint("127.0.0.1", 7173))
    outcomes = {}
    try:
        lay_tree()
        with contextlib.ExitStack() as running:
            running.enter_context(loaded(args.module))
            running.enter_context(grants.served(program=args.server, unshare=args.unshare,
                                                run=served))
            rules(args.ctl, served)
            census = running.enter_context(speed.census(args.census, served.server))
            running.enter_context(mounted(census.endpoint))
            outcomes = {
                "immutable-mount": outcome(
                    "immutable-mount",
                    lambda: mount_is_immutable(census.endpoint, args.findmnt)),
                "immutable-cache": outcome("immutable-cache", lambda: cached(census)),
                "immutable-xattr-names": outcome(
                    "immutable-xattr-names", lambda: xattr_names_missing(census)),
                "immutable-overlay": outcome("immutable-overlay", overlaid),
                "immutable-shared-inode": outcome(
                    "immutable-shared-inode", lambda: shared_inode(census.endpoint)),
                "immutable-reconnect": outcome(
                    "immutable-reconnect", lambda: reconnected(args.ctl, served, census)),
                "immutable-downgrade": outcome(
                    "immutable-downgrade", lambda: downgraded(args.ctl, served)),
            }
        outcomes["immutable-downgrade-unwindowed"] = outcome(
            "immutable-downgrade-unwindowed", lambda: unwindowed(args))
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        # A mount, a server or a module that did not end cleanly fails every
        # case, since it may have answered them.
        print(f"voidport immutable: {error}", flush=True)
        outcomes = {}
    for case in CASES:
        subprocess.run(["guest-verdict", case, "ok" if outcomes.get(case) else "FAILED"],
                       check=True)


if __name__ == "__main__":
    main()
