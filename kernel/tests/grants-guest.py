#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check that a client caches attributes and names under the grants of the
server, and that a change beside the mount still shows through it.

The client is the FUSE client, or the kernel module, which the run loads and
unloads again. The server runs inside the guest, so the host kernel the server
runs on is the guest kernel, which delegates. Each case first checks that the
mount answers a repeated stat itself, then changes the tree beside the mount
and checks that the change shows at the next stat or lookup through the mount.
"""

import argparse
from collections.abc import Callable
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
records = speed.records

# The `voidportd share` command shares the directory in this namespace.
NAMESPACE = "share"
READY = "serving a data listener"
# A stat that the server answers sends at least one request, so this many stats
# that send fewer were answered by the guest, even when the client sends a
# request of its own meanwhile, such as a renewal of its page window.
REPEATS = 8


class Uncached(Exception):
    """The mount asked the server again for what a grant covers."""


class Undelegated(Exception):
    """The server has no delegation of a name the mount looked up."""


@dataclasses.dataclass(frozen=True)
class Labels:
    """The labels of the runs of a kind of client: the prefix of their
    verdicts, and the type of their mount as findmnt shows it."""

    verdicts: str
    filesystem: str


LABELS = {
    records.Client.USERSPACE: Labels("", "fuse"),
    records.Client.KERNEL: Labels("module-", "voidport"),
}


@dataclasses.dataclass(frozen=True)
class Run:
    """What one client is checked with: its own tree, server state and port,
    since a run of each client can follow the other in one guest, and what
    ends the run once the mount and the server ended."""

    client: speed.Kernel | speed.Userspace
    tree: Path
    state: Path
    server: speed.Endpoint
    teardown: Callable[[], object]

    @property
    def labels(self):
        return LABELS[self.client.kind]


def fuse_run(program):
    return Run(speed.Userspace(NAMESPACE, program), Path("/grants/fuse/tree"),
               Path("/run/voidport-grants-fuse"), speed.Endpoint("127.0.0.1", 7171),
               teardown=lambda: None)


def module_run(module):
    """The run unloads the module, so that the cases after it load it as
    before."""
    return Run(speed.Kernel(NAMESPACE, module), Path("/grants/module/tree"),
               Path("/run/voidport-grants-module"), speed.Endpoint("127.0.0.1", 7172),
               teardown=partial(subprocess.run, ["rmmod", "voidport"], check=True))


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
        return (self.device, self.inode) == identity(path)


def identity(path):
    """The device and inode of `path`, in the form `lslocks` shows them."""
    status = os.stat(path)
    return f"{os.major(status.st_dev)}:{os.minor(status.st_dev)}", status.st_ino


def serving_process(pid):
    """The pid of the process that handles the requests of the server whose
    pid is `pid`: its only child. The kernel lists a child under the thread
    that started it, so every thread of the server is read."""
    [child] = [
        child
        for children in Path(f"/proc/{pid}/task").glob("*/children")
        for child in children.read_text().split()
    ]
    return int(child)


def locks(lslocks, pid):
    listed = subprocess.run(
        [lslocks, "--json", "--output", "TYPE,MAJ:MIN,INODE", "--pid", str(pid)],
        check=True, stdout=subprocess.PIPE, text=True).stdout
    # lslocks prints nothing for a process without locks.
    return [Lock.read(lock) for lock in json.loads(listed)["locks"]] if listed else []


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


def lay_tree(tree):
    """Lays the served tree on a tmpfs, which delegates. The server grants
    attributes only on a mount that updates no access times."""
    tree.parent.mkdir(parents=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "noatime", "tmpfs", str(tree.parent)],
                   check=True)
    (tree / "names").mkdir(parents=True)
    for name in ("file", "appended", "touched"):
        (tree / name).write_bytes(name.encode())
    (tree / "file").chmod(0o644)
    for name in ("renamed", "removed", "linked"):
        (tree / "names" / name).write_bytes(name.encode())


@contextlib.contextmanager
def served(*, program, unshare, run):
    """Shares the tree of `run` once the server reports its listener. The log
    of the server goes on to the console, so the server never waits for a full
    pipe.

    The server runs in a mount namespace of its own, as a server beside a
    guest does. In the namespace of the client, the mount of the client would
    change the mount table watched by the server. The server then recalls
    every grant and gives up the delegations while the cases stat through the
    mount. `unshare` runs the server in its own process, so the pid of the
    process started here is the pid of the server. The server takes its
    delegations in the process that handles requests, its only child."""
    run.state.mkdir(parents=True)
    server = subprocess.Popen(
        [unshare, "--mount", "--propagation", "private",
         program, "--state", str(run.state / "state.toml"),
         "--control-socket", str(run.state / "control.sock"),
         "share", str(run.tree), "--addr", f"{run.server.host}:{run.server.port}"],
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
    listed = locks(mount.lslocks, serving_process(mount.server.pid))
    missing = [name for name in ("file", "names")
               if not any(lock.type == "DELEG" and lock.covers(mount.host / name)
                          for lock in listed)]
    if missing:
        names = ", ".join(f"{name} {identity(mount.host / name)}" for name in missing)
        raise Undelegated(f"{names} not covered by a delegation; locks of the server: {listed}")
    return True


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
    except (OSError, Uncached, Undelegated) as error:
        print(f"voidport grants: {case}: {error}", flush=True)
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    clients = parser.add_mutually_exclusive_group(required=True)
    clients.add_argument("--client", help="the program of the FUSE client")
    clients.add_argument("--module", help="the kernel module, which the run loads and unloads")
    parser.add_argument("--census", required=True, help="voidport-wire-census")
    parser.add_argument("--lslocks", required=True)
    parser.add_argument("--unshare", required=True)
    parser.add_argument("--findmnt", required=True)
    args = parser.parse_args()
    run = module_run(args.module) if args.module else fuse_run(args.client)
    client = run.client
    outcomes = {}
    try:
        lay_tree(run.tree)
        client.prepare()
        with contextlib.ExitStack() as running:
            running.callback(run.teardown)
            server = running.enter_context(served(program=args.server, unshare=args.unshare, run=run))
            census = running.enter_context(speed.census(args.census, run.server))
            running.enter_context(client.mounted(census.endpoint))
            expected = run.labels.filesystem
            if (mounted := filesystem(args.findmnt, client.mountpoint)) != expected:
                raise RuntimeError(f"the mount is of type {mounted}, not {expected}")
            guest = running.enter_context(opened(client.mountpoint / run.tree.relative_to("/")))
            mount = Mount(run.tree, guest, census, server, args.lslocks)
            outcomes = {case: outcome(case, partial(check, mount))
                        for case, check in CASES.items()}
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        # A mount, a server or a module that did not end cleanly fails every
        # case, since it may have answered them.
        print(f"voidport grants: {error}", flush=True)
        outcomes = {}
    for case in CASES:
        subprocess.run(["guest-verdict", run.labels.verdicts + case,
                        "ok" if outcomes.get(case) else "FAILED"], check=True)


if __name__ == "__main__":
    main()
