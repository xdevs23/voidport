#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check that the FUSE client caches attributes and names under the grants of
the server, and that a change beside the mount still shows through it.

The server runs inside the guest, so the host kernel the server runs on is the
guest kernel, which delegates. Each case first checks that the mount answers a
repeated stat itself, then changes the tree beside the mount and checks that
the change shows at the next stat or lookup through the mount.
"""

import argparse
import contextlib
import dataclasses
from functools import partial
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import threading


def helper(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


speed = helper("speed-guest")

TREE = Path("/grants/tree")
STATE = Path("/run/voidport-grants")
# The `voidportd share` command shares the directory in this namespace.
NAMESPACE = "share"
SERVER = speed.Endpoint("127.0.0.1", 7171)
READY = "serving a data listener"
# A stat that the server answers sends at least one request, so this many stats
# that send fewer were answered by the guest, even when the client sends a
# request of its own meanwhile, such as a renewal of its page window.
REPEATS = 8


class Uncached(Exception):
    """The mount asked the server again for what a grant covers."""


@dataclasses.dataclass(frozen=True)
class Lock:
    """A lock as `lslocks --json` shows it."""

    type: str
    device: str
    inode: int

    @classmethod
    def read(cls, document):
        return cls(document["type"], document["maj:min"], document["inode"])

    def covers(self, path):
        status = os.stat(path)
        return (self.device, self.inode) == (
            f"{os.major(status.st_dev)}:{os.minor(status.st_dev)}", status.st_ino)


def delegations(lslocks, pid):
    listed = subprocess.run(
        [lslocks, "--json", "--output", "TYPE,MAJ:MIN,INODE", "--pid", str(pid)],
        check=True, stdout=subprocess.PIPE, text=True).stdout
    # lslocks prints nothing for a process without locks.
    locks = json.loads(listed)["locks"] if listed else []
    return [lock for lock in map(Lock.read, locks) if lock.type == "DELEG"]


def filesystem(findmnt, mountpoint):
    shown = subprocess.run(
        [findmnt, "--json", "--mountpoint", str(mountpoint), "--output", "FSTYPE"],
        check=True, stdout=subprocess.PIPE, text=True).stdout
    [mounted] = json.loads(shown)["filesystems"]
    return mounted["fstype"]


@dataclasses.dataclass(frozen=True)
class Mount:
    """The tree beside the mount (`host`) and in the mount (`guest`), opened so
    that a walk from it looks up only names that a grant can cover, with the
    census between the mount and the server."""

    host: Path
    guest: int
    census: speed.Census
    server: subprocess.Popen
    lslocks: str

    def stat(self, name):
        return os.stat(name, dir_fd=self.guest)

    def exists(self, name):
        try:
            self.stat(name)
        except FileNotFoundError:
            return False
        return True

    def cached(self, name):
        """Stats `name`, and raises `Uncached` unless the mount then answers
        the same stat itself."""
        status = self.stat(name)
        sent = self.census.running().requests
        for _ in range(REPEATS):
            self.stat(name)
        if self.census.running().requests - sent >= REPEATS:
            raise Uncached(f"repeated stats of {name} ask the server")
        return status


def lay_tree():
    """Lays the served tree on a tmpfs, which delegates. The server grants
    attributes only on a mount that updates no access times."""
    TREE.parent.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "noatime", "tmpfs", str(TREE.parent)],
                   check=True)
    (TREE / "names").mkdir(parents=True)
    for name in ("file", "appended", "touched"):
        (TREE / name).write_bytes(name.encode())
    (TREE / "file").chmod(0o644)
    for name in ("renamed", "removed", "linked"):
        (TREE / "names" / name).write_bytes(name.encode())


@contextlib.contextmanager
def served(program):
    """Shares the tree once the server reports its listener. The log of the
    server goes on to the console, so the server never waits for a full pipe."""
    STATE.mkdir(parents=True)
    server = subprocess.Popen(
        [program, "--state", str(STATE / "state.toml"),
         "--control-socket", str(STATE / "control.sock"),
         "share", str(TREE), "--addr", f"{SERVER.host}:{SERVER.port}"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env={**os.environ, "RUST_LOG": "info"})
    reported = threading.Event()
    serving = []

    def relay():
        for line in server.stdout:
            print(line, end="", flush=True)
            if READY in line and not serving:
                serving.append(line)
                reported.set()
        reported.set()

    relaying = threading.Thread(target=relay)
    relaying.start()
    try:
        reported.wait()
        if not serving:
            raise RuntimeError(f"the server exited with {server.wait()} before it served")
        yield server
    finally:
        server.terminate()
        server.wait()
        relaying.join()


@contextlib.contextmanager
def opened(directory):
    descriptor = os.open(directory, os.O_PATH | os.O_DIRECTORY)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def delegated(mount):
    """A getattr of `file` and a lookup in `names` through the mount leave the
    server with a delegation of each."""
    mount.stat("names/renamed")
    mount.stat("file")
    held = delegations(mount.lslocks, mount.server.pid)
    return all(any(delegation.covers(mount.host / name) for delegation in held)
               for name in ("file", "names"))


def attributes_changed(mount):
    mount.cached("file")
    (mount.host / "file").chmod(0o600)
    return mount.stat("file").st_mode & 0o777 == 0o600


def appended(mount):
    before = mount.cached("appended")
    with (mount.host / "appended").open("ab") as appending:
        appending.write(b"more")
    after = mount.stat("appended")
    return (after.st_size == before.st_size + len(b"more")
            and after.st_mtime_ns != before.st_mtime_ns)


def touched(mount):
    mount.cached("touched")
    os.utime(mount.host / "touched", ns=(0, 0))
    return mount.stat("touched").st_mtime_ns == 0


def linked(mount):
    before = mount.cached("names/linked")
    os.link(mount.host / "names" / "linked", mount.host / "names" / "link")
    return mount.stat("names/linked").st_nlink == before.st_nlink + 1 and mount.exists("names/link")


def renamed(mount):
    mount.cached("names/renamed")
    (mount.host / "names" / "renamed").rename(mount.host / "names" / "moved")
    return not mount.exists("names/renamed") and mount.exists("names/moved")


def removed(mount):
    mount.cached("names/removed")
    (mount.host / "names" / "removed").unlink()
    return not mount.exists("names/removed")


def created(mount):
    """A directory created beside the mount shows, and so do the new link
    count and modification time of its parent."""
    before = mount.cached("names")
    if mount.exists("names/created"):
        return False
    (mount.host / "names" / "created").mkdir()
    after = mount.stat("names")
    return (mount.exists("names/created") and after.st_nlink == before.st_nlink + 1
            and after.st_mtime_ns != before.st_mtime_ns)


# The cases by verdict, in the order they run: the first one looks up names
# that the later ones change.
CASES = {
    "grant-delegated": delegated,
    "grant-attributes": attributes_changed,
    "grant-append": appended,
    "grant-utime": touched,
    "grant-link": linked,
    "grant-rename": renamed,
    "grant-unlink": removed,
    "grant-create": created,
}


def outcome(case, check):
    try:
        return check()
    except (OSError, Uncached) as error:
        print(f"voidport grants: {case}: {error}", flush=True)
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--census", required=True, help="voidport-wire-census")
    parser.add_argument("--lslocks", required=True)
    parser.add_argument("--findmnt", required=True)
    args = parser.parse_args()
    outcomes = {}
    try:
        lay_tree()
        client = speed.Userspace(NAMESPACE, args.client)
        client.prepare()
        with (served(args.server) as server, speed.census(args.census, SERVER) as census,
              client.mounted(census.endpoint)):
            if (mounted := filesystem(args.findmnt, client.mountpoint)) != "fuse":
                raise RuntimeError(f"the mount is of type {mounted}, not fuse")
            with opened(client.mountpoint / TREE.relative_to("/")) as guest:
                mount = Mount(TREE, guest, census, server, args.lslocks)
                outcomes = {case: outcome(case, partial(check, mount))
                            for case, check in CASES.items()}
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        # A mount or a server that did not end cleanly fails every case, since
        # it may have answered them.
        print(f"voidport grants: {error}", flush=True)
        outcomes = {}
    for case in CASES:
        subprocess.run(["guest-verdict", case, "ok" if outcomes.get(case) else "FAILED"],
                       check=True)


if __name__ == "__main__":
    main()
