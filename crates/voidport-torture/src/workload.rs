use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use voidport::mount::TeardownError;
use voidport::url::{Endpoint, MountUrl};
use voidport_control::{
    ErrorCode, Listener, NamespaceName, Reply, Request, Response, Rule, ShareMode, XattrRule,
    XattrVerdict,
};

use crate::connections::Connections;
use crate::invariant::{Ending, Findings, Outage, Violation};
use crate::metrics::Class;
use crate::mounts::{Fleet, TortureMount, mount_index};
use crate::reference::Reference;
use crate::server::{Stop, Stopped, Supervisor};
use crate::wire;

const APPEND_RECORD: usize = 128;

const BLOCK: usize = 4096;

const STREAM_BLOCK: usize = 512 * 1024;

const STREAM_BLOCKS: u64 = 4;

pub const LOCK_OWNERS_PER_WORKER: u64 = 64;

const LISTENER_CADENCE: Duration = Duration::from_millis(200);

const RESTART_SLICE: Duration = Duration::from_millis(250);

const OWNER_SAMPLE: u64 = 16;

pub mod names {
    pub const TREE: &str = "torture-tree";
    pub const CROWDED: &str = "torture-crowded";
    pub const SHARED: &str = "torture-shared";
    pub const WORK: &str = "torture-work";
    pub const LOCK_FILE: &str = "torture-shared/lock.target";
    pub const APPEND_FILE: &str = "torture-shared/append.log";
}

#[derive(Clone, Copy, Debug)]
pub struct Seed {
    pub tree_dirs: u64,
    pub tree_files: u64,
    pub crowded: u64,
    pub contended: u64,
    pub open_set: u64,
}

impl Default for Seed {
    fn default() -> Self {
        Self {
            tree_dirs: 8,
            tree_files: 32,
            crowded: 512,
            contended: 8,
            open_set: 32,
        }
    }
}

impl Seed {
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.tree_dirs * (self.tree_files + 1) + self.crowded + self.contended + 16
    }

    pub fn build(&self, root: &Path) -> io::Result<()> {
        for directory in [names::TREE, names::CROWDED, names::SHARED, names::WORK] {
            fs::create_dir_all(root.join(directory))?;
        }
        for directory in 0..self.tree_dirs {
            let path = root.join(names::TREE).join(format!("dir-{directory}"));
            fs::create_dir_all(&path)?;
            for file in 0..self.tree_files {
                write_if_absent(&path.join(format!("file-{file}")), b"torture")?;
            }
        }
        for entry in 0..self.crowded {
            write_if_absent(
                &root.join(names::CROWDED).join(format!("entry-{entry}")),
                b"torture",
            )?;
        }
        write_if_absent(&root.join(names::LOCK_FILE), &[0u8; 64])?;
        write_if_absent(&root.join(names::APPEND_FILE), &[])?;
        for file in 0..self.contended {
            write_if_absent(
                &root.join(names::SHARED).join(format!("contend-{file}")),
                &vec![0u8; BLOCK * 4],
            )?;
        }
        Ok(())
    }
}

fn write_if_absent(path: &Path, contents: &[u8]) -> io::Result<()> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => file.write_all(contents),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

#[derive(Debug)]
pub enum State {
    Walk(Vec<PathBuf>),
    Counter(u64),
    Storm(Box<Storm>),
    Restarts {
        due: Option<Instant>,
        performed: u64,
    },
    Listeners(Vec<String>),
    Empty,
}

impl State {
    #[must_use]
    pub fn for_class(class: Class) -> Self {
        match class {
            Class::Walk => Self::Walk(Vec::new()),
            Class::Locks => Self::Storm(Box::default()),
            Class::Churn
            | Class::Rename
            | Class::OpenClose
            | Class::Contend
            | Class::Xattr
            | Class::Special
            | Class::Rules
            | Class::Stream => Self::Counter(0),
            Class::Listeners => Self::Listeners(Vec::new()),
            Class::Restart => Self::Restarts {
                due: None,
                performed: 0,
            },
            Class::List | Class::Append | Class::Remount => Self::Empty,
        }
    }

    fn walk(&mut self) -> &mut Vec<PathBuf> {
        match self {
            Self::Walk(stack) => stack,
            _ => unreachable!("a walk worker carries a walk stack"),
        }
    }

    fn next(&mut self) -> u64 {
        match self {
            Self::Counter(counter) => {
                *counter = counter.wrapping_add(1);
                *counter
            }
            _ => unreachable!("this class's worker carries a counter"),
        }
    }
}

#[derive(Debug, Default)]
pub struct Storm {
    session: Option<wire::Session>,
    handle: u64,
    locking: Vec<(u64, u64)>,
    unlocking: Vec<(u64, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cadence {
    Every(Duration),
    EachOperation,
}

impl Cadence {
    fn restart_due(self, due: &mut Option<Instant>) -> bool {
        match self {
            Self::EachOperation => true,
            Self::Every(interval) => {
                std::thread::sleep(RESTART_SLICE);
                Instant::now() >= *due.get_or_insert_with(|| Instant::now() + interval)
            }
        }
    }

    fn restarted(self, due: &mut Option<Instant>) {
        if let Self::Every(interval) = self {
            *due = Some(Instant::now() + interval);
        }
    }

    fn kill_delay(self, attempt: u64) -> Option<Duration> {
        match self {
            Self::Every(_) => Some(kill_offset(attempt)),
            Self::EachOperation => None,
        }
    }
}

pub struct Site<'a> {
    pub mounts: &'a [TortureMount],
    pub fleet: &'a Fleet,
    pub index: u64,
    pub seed: Seed,
    pub server: Option<&'a Supervisor>,
    pub control: Option<&'a Path>,
    pub findings: &'a Findings,
    pub connections: &'a Arc<Connections>,
    pub outage: &'a Outage,
    pub(crate) reference: &'a Reference,
    pub started: Instant,
    pub cadence: Cadence,
    pub stop: &'a AtomicBool,
}

impl Site<'_> {
    fn mount(&self) -> &Path {
        self.mounts[mount_index(self.index, self.mounts.len())].root()
    }

    fn other_mount(&self) -> &Path {
        self.mounts[mount_index(self.index + 1, self.mounts.len())].root()
    }

    fn url(&self) -> &MountUrl {
        self.mounts[mount_index(self.index, self.mounts.len())].url()
    }

    fn scratch_name(&self, class: Class) -> String {
        format!("{}/{}-{}", names::WORK, class.name(), self.index)
    }

    fn scratch(&self, class: Class) -> io::Result<PathBuf> {
        let path = self.mount().join(self.scratch_name(class));
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    fn namespace_path(&self, relative: &str) -> String {
        let subpath = String::from_utf8_lossy(&self.url().subpath).into_owned();
        format!("{}/{relative}", subpath.trim_end_matches('/'))
    }

    fn namespace(&self) -> &NamespaceName {
        &self.url().namespace
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn prove_wrong(&self, class: Class, detail: String) {
        self.findings.file(Violation::Contract {
            class,
            detail,
            elapsed_ms: self.elapsed_ms(),
        });
    }

    fn server_generation(&self) -> u64 {
        self.outage.generation()
    }

    fn same_server(&self, generation: u64) -> bool {
        !self.outage.open_now() && self.server_generation() == generation
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn wait_within(
        &self,
        class: Class,
        generation: u64,
        never_arrived: String,
        mut condition: impl FnMut() -> bool,
    ) -> io::Result<()> {
        let ending = Ending::now(self.reference);
        while !condition() {
            if self.stopping() || !self.same_server(generation) {
                return Err(io::Error::other(
                    "the run stopped or the server restarted before the cycle saw its state",
                ));
            }
            if ending.stalled(self.reference) {
                self.prove_wrong(class, never_arrived.clone());
                return Err(io::Error::other(never_arrived));
            }
            std::thread::yield_now();
        }
        Ok(())
    }

    fn healing(&self, server: &Supervisor) -> Healing {
        if self.stopping() {
            return Healing::Abandoned;
        }
        match server.has_exited() {
            Ok(false) => Healing::Possible,
            Ok(true) => Healing::ServerGone,
            Err(error) => {
                eprintln!(
                    "voidport-torture: whether the server still runs is unknown, so the mounts \
                     are not waited for: {error}"
                );
                Healing::Abandoned
            }
        }
    }

    fn control_call(
        &self,
        class: Class,
        request: &Request,
        tolerated: &[ErrorCode],
    ) -> io::Result<Option<Reply>> {
        let socket = self
            .control
            .ok_or_else(|| io::Error::other("this run has no control socket"))?;
        let _mutating = self.server.map(Supervisor::mutating);
        let mut control = self.connections.connect_control(socket)?;
        let answer = control.client.call(request).map_err(io::Error::other)?;
        match answer.response {
            Response::Ok { result } => Ok(Some(result)),
            Response::Error { error } if tolerated.contains(&error.code) => Ok(None),
            Response::Error { error } => {
                if !self.outage.open_now() {
                    self.prove_wrong(
                        class,
                        format!(
                            "the server refused {} with {}: {}",
                            request.operation(),
                            error.code.as_str(),
                            error.message
                        ),
                    );
                }
                Err(io::Error::other(format!(
                    "{} refused: {}",
                    request.operation(),
                    error.code.as_str()
                )))
            }
        }
    }
}

pub fn step(class: Class, site: &Site<'_>, state: &mut State) -> io::Result<()> {
    match class {
        Class::Walk => walk(site, state),
        Class::List => list(site),
        Class::Churn => churn(site, state),
        Class::Locks => locks(site, state),
        Class::Append => append(site),
        Class::Xattr => xattr(site, state),
        Class::Rename => rename(site, state),
        Class::OpenClose => open_close(site, state),
        Class::Remount => remount(site),
        Class::Contend => contend(site, state),
        Class::Restart => restart(site, state),
        Class::Special => special(site, state),
        Class::Rules => rules(site, state),
        Class::Listeners => listeners(site, state),
        Class::Stream => streamed_write(site, state),
    }
}

fn walk(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let root = site.mount().to_path_buf();
    let stack = state.walk();
    let directory = stack.pop().unwrap_or(root);
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        if let Ok(metadata) = entry.metadata()
            && metadata.is_dir()
        {
            stack.push(entry.path());
        }
    }
    Ok(())
}

fn list(site: &Site<'_>) -> io::Result<()> {
    for entry in fs::read_dir(site.mount().join(names::CROWDED))? {
        drop(entry?);
    }
    Ok(())
}

fn churn(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let scratch = site.scratch(Class::Churn)?;
    let counter = state.next();
    let path = scratch.join(format!("churn-{counter}"));
    let mut file = File::create(&path)?;
    file.write_all(&vec![b'c'; BLOCK])?;
    drop(file);
    fs::remove_file(&path)
}

fn locks(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let State::Storm(storm) = state else {
        unreachable!("a lock worker carries a storm");
    };
    let base = site.index * LOCK_OWNERS_PER_WORKER + 1;
    if storm.session.is_none() {
        let mut session =
            wire::Session::mount(site.url(), site.connections).map_err(io::Error::other)?;
        let node = session
            .lookup(names::SHARED)
            .and_then(|shared| {
                session
                    .lookup_in(shared, "lock.target")
                    .map(|node| (shared, node))
            })
            .map_err(io::Error::other)?;
        storm.handle = session.open(node.1).map_err(io::Error::other)?;
        storm.locking.clear();
        storm.unlocking.clear();
        for owner in base..base + LOCK_OWNERS_PER_WORKER {
            let request = session
                .send_lock(storm.handle, owner, true)
                .map_err(io::Error::other)?;
            storm.locking.push((request, owner));
        }
        storm.session = Some(session);
    }

    let outcome = one_acquisition(storm);
    if outcome.is_err() {
        storm.session = None;
    }
    outcome
}

fn one_acquisition(storm: &mut Storm) -> io::Result<()> {
    let session = storm
        .session
        .as_mut()
        .ok_or_else(|| io::Error::other("no session"))?;
    loop {
        let (request, status) = session.receive_lock().map_err(io::Error::other)?;
        if let Some(position) = storm
            .locking
            .iter()
            .position(|(pending, _)| *pending == request)
        {
            let (_, owner) = storm.locking.remove(position);
            if status != 0 {
                return Err(io::Error::from_raw_os_error(-status));
            }
            let request = session
                .send_unlock(storm.handle, owner)
                .map_err(io::Error::other)?;
            storm.unlocking.push((request, owner));
            return Ok(());
        }
        if let Some(position) = storm
            .unlocking
            .iter()
            .position(|(pending, _)| *pending == request)
        {
            let (_, owner) = storm.unlocking.remove(position);
            let request = session
                .send_lock(storm.handle, owner, true)
                .map_err(io::Error::other)?;
            storm.locking.push((request, owner));
        }
    }
}

fn append(site: &Site<'_>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .append(true)
        .open(site.mount().join(names::APPEND_FILE))?;
    file.write_all(&[b'a'; APPEND_RECORD])
}

const XATTR_POLICY_ERRNOS: [rustix::io::Errno; 3] = [
    rustix::io::Errno::PERM,
    rustix::io::Errno::NODATA,
    rustix::io::Errno::OPNOTSUPP,
];

fn tolerating(outcome: Result<(), rustix::io::Errno>) -> io::Result<()> {
    match outcome {
        Ok(()) => Ok(()),
        Err(errno) if XATTR_POLICY_ERRNOS.contains(&errno) => Ok(()),
        Err(errno) => Err(io::Error::from_raw_os_error(errno.raw_os_error())),
    }
}

fn xattr(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let scratch = site.scratch(Class::Xattr)?;
    let counter = state.next();
    let path = scratch.join("xattr-target");
    write_if_absent(&path, b"x")?;
    let value = counter.to_le_bytes();
    let path = path.to_string_lossy().into_owned();

    for name in [
        format!("user.torture-{}", counter % 8),
        format!("security.torture-{}", counter % 4),
    ] {
        tolerating(rustix::fs::setxattr(
            path.as_str(),
            &name,
            &value,
            rustix::fs::XattrFlags::empty(),
        ))?;
        let mut buffer = [0u8; 64];
        tolerating(rustix::fs::getxattr(path.as_str(), &name, &mut buffer).map(|_| ()))?;
        tolerating(rustix::fs::listxattr(path.as_str(), &mut [0u8; 1024]).map(|_| ()))?;
        tolerating(rustix::fs::removexattr(path.as_str(), &name))?;
    }

    special_files(&scratch, counter).map(|_| ())
}

fn special_files(scratch: &Path, counter: u64) -> io::Result<Vec<(PathBuf, fs::Metadata)>> {
    let mut made = Vec::with_capacity(2);
    for (kind, label) in [
        (rustix::fs::FileType::Fifo, "fifo"),
        (rustix::fs::FileType::Socket, "socket"),
    ] {
        let path = scratch.join(format!("{label}-{counter}"));
        match rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            kind,
            rustix::fs::Mode::from_bits_truncate(0o644),
            0,
        ) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(errno) => return Err(io::Error::from_raw_os_error(errno.raw_os_error())),
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.len() > 0 {
            return Err(io::Error::other(format!(
                "{} is a {label} and should hold no data, got {} bytes",
                path.display(),
                metadata.len()
            )));
        }
        fs::remove_file(&path)?;
        made.push((path, metadata));
    }
    Ok(made)
}

fn symbolic_link(scratch: &Path, counter: u64) -> io::Result<(PathBuf, fs::Metadata)> {
    let path = scratch.join(format!("link-{counter}"));
    let target = format!("target-{counter}");
    match std::os::unix::fs::symlink(&target, &path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let read = fs::read_link(&path)?;
    if read != Path::new(&target) {
        return Err(io::Error::other(format!(
            "{} was made to point at {target:?} and reads back as {}",
            path.display(),
            read.display()
        )));
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_symlink() {
        return Err(io::Error::other(format!(
            "{} was made as a symbolic link and stats as {:?}",
            path.display(),
            metadata.file_type()
        )));
    }
    fs::remove_file(&path)?;
    Ok((path, metadata))
}

fn special(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let scratch = site.scratch(Class::Special)?;
    let counter = state.next();
    let mut made = special_files(&scratch, counter)?;
    made.push(symbolic_link(&scratch, counter)?);

    if counter.is_multiple_of(OWNER_SAMPLE) {
        let reference = fs::metadata(site.mount().join(names::LOCK_FILE))?;
        for (path, metadata) in &made {
            if (metadata.uid(), metadata.gid()) != (reference.uid(), reference.gid()) {
                site.prove_wrong(
                    Class::Special,
                    format!(
                        "{} is presented as {}:{} where everything else this mount made is {}:{}",
                        path.display(),
                        metadata.uid(),
                        metadata.gid(),
                        reference.uid(),
                        reference.gid()
                    ),
                );
            }
        }
    }
    Ok(())
}

fn rename(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let scratch = site.scratch(Class::Rename)?;
    let counter = state.next();
    let original = scratch.join(format!("rename-{counter}"));
    let renamed = scratch.join(format!("renamed-{counter}"));

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&original)?;
    file.write_all(b"before the rename")?;
    fs::rename(&original, &renamed)?;
    file.write_all(b"after the rename")?;

    fs::remove_file(&renamed)?;
    file.write_all(b"after the unlink")?;
    file.rewind()?;
    let mut contents = Vec::new();
    if file.read_to_end(&mut contents)? == 0 {
        return Err(io::Error::other("an unlinked open file read back empty"));
    }
    Ok(())
}

fn open_close(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let scratch = site.scratch(Class::OpenClose)?;
    let counter = state.next();
    let path = scratch.join(format!("open-{}", counter % site.seed.open_set));
    write_if_absent(&path, b"o")?;
    let mut file = File::open(&path)?;
    let mut byte = [0u8; 1];
    let _read = file.read(&mut byte)?;
    Ok(())
}

fn remount(site: &Site<'_>) -> io::Result<()> {
    let mut mount = site
        .fleet
        .mount(&format!("cycle-{}", site.index), site.url())
        .map_err(io::Error::other)?;
    let listed = fs::read_dir(mount.root())?.count();
    let read = fs::read(mount.root().join(names::LOCK_FILE));
    mount.unmount().map_err(|error| match error {
        TeardownError::Unmount(kernel) => kernel,
        ended => io::Error::other(ended),
    })?;
    if listed == 0 && read.is_ok() {
        return Err(io::Error::other(
            "the remounted root listed nothing but its lock file read",
        ));
    }
    Ok(())
}

fn contend(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let counter = state.next();
    let name = format!("contend-{}", counter % site.seed.contended);
    let mine = site.mount().join(names::SHARED).join(&name);
    let theirs = site.other_mount().join(names::SHARED).join(&name);

    let offset = (counter % 4) * BLOCK as u64;
    let mut file = OpenOptions::new().read(true).write(true).open(&mine)?;
    let _position = file.seek(SeekFrom::Start(offset))?;
    file.write_all(&vec![b'w'; BLOCK])?;
    drop(file);

    let mut file = File::open(&theirs)?;
    let _position = file.seek(SeekFrom::Start(offset))?;
    let mut block = vec![0u8; BLOCK];
    file.read_exact(&mut block)?;
    let _stat = fs::metadata(&theirs)?;
    Ok(())
}

fn streamed_write(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let counter = state.next();
    let scratch = site.scratch(Class::Stream)?;

    let round = u8::try_from(counter % 251).map_err(io::Error::other)?;
    let block: Vec<u8> = (1..=251)
        .cycle()
        .skip(usize::from(round))
        .take(STREAM_BLOCK)
        .collect();
    let offset = (counter % STREAM_BLOCKS) * STREAM_BLOCK as u64;
    let path = scratch.join("streamed.bin");

    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    file.write_all_at(&block, offset)?;
    let theirs = site
        .other_mount()
        .join(site.scratch_name(Class::Stream))
        .join("streamed.bin");
    let mut read = vec![0u8; STREAM_BLOCK];
    File::open(&theirs)?.read_exact_at(&mut read, offset)?;
    drop(file);
    if read != block {
        return Err(io::Error::other(format!(
            "{} read back differently at {offset} right after the write returned",
            theirs.display()
        )));
    }
    Ok(())
}

fn rules(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let _cycle = state.next();
    let generation = site.server_generation();
    let namespace = site.namespace().clone();
    let directory = site.namespace_path(&site.scratch_name(Class::Rules));
    let hidden_path = format!("{directory}/hidden");

    for path in [&hidden_path, &directory] {
        drop(site.control_call(
            Class::Rules,
            &Request::RuleRemove {
                namespace: namespace.clone(),
                path: path.clone(),
                r#match: None,
                names_file: None,
            },
            &[ErrorCode::NotFound],
        )?);
    }

    let scratch = site.scratch(Class::Rules)?;
    let file = scratch.join("hidden");
    write_if_absent(&file, b"r")?;

    let hide = Request::RuleAdd {
        namespace: namespace.clone(),
        rule: Rule::new(&hidden_path, ShareMode::Hidden),
    };
    let reveal = Request::RuleRemove {
        namespace: namespace.clone(),
        path: hidden_path.clone(),
        r#match: None,
        names_file: None,
    };

    drop(site.control_call(Class::Rules, &hide, &[ErrorCode::AlreadyExists])?);
    let vanished = || matches!(fs::symlink_metadata(&file), Err(error) if error.kind() == io::ErrorKind::NotFound);
    let hidden = site.wait_within(
        Class::Rules,
        generation,
        format!("{} still resolved after adding hidden rule", file.display()),
        vanished,
    );
    drop(site.control_call(Class::Rules, &reveal, &[ErrorCode::NotFound])?);
    hidden?;
    site.wait_within(
        Class::Rules,
        generation,
        format!(
            "{} failed to resolve after removing hidden rule",
            file.display()
        ),
        || fs::symlink_metadata(&file).is_ok(),
    )?;

    re_mode(site, &namespace, &directory)?;
    if !site.same_server(generation) {
        return Ok(());
    }
    attribute_rule(site, generation, &namespace, &scratch)
}

fn re_mode(site: &Site<'_>, namespace: &NamespaceName, path: &str) -> io::Result<()> {
    for mode in [ShareMode::Ro, ShareMode::Rw] {
        drop(site.control_call(
            Class::Rules,
            &Request::RuleAdd {
                namespace: namespace.clone(),
                rule: Rule::new(path, mode),
            },
            &[ErrorCode::AlreadyExists],
        )?);
        drop(site.control_call(
            Class::Rules,
            &Request::RuleRemove {
                namespace: namespace.clone(),
                path: path.to_owned(),
                r#match: None,
                names_file: None,
            },
            &[ErrorCode::NotFound],
        )?);
    }
    Ok(())
}

fn attribute_rule(
    site: &Site<'_>,
    generation: u64,
    namespace: &NamespaceName,
    scratch: &Path,
) -> io::Result<()> {
    let target = scratch.join("rules-target");
    write_if_absent(&target, b"a")?;
    let target = target.to_string_lossy().into_owned();
    let attribute = format!("user.torture-rules-{}", site.index);

    drop(site.control_call(
        Class::Rules,
        &Request::XattrRemove {
            namespace: namespace.clone(),
            r#match: attribute.clone(),
        },
        &[ErrorCode::NotFound],
    )?);

    rustix::fs::setxattr(
        target.as_str(),
        &attribute,
        b"visible",
        rustix::fs::XattrFlags::empty(),
    )
    .map_err(|errno| io::Error::from_raw_os_error(errno.raw_os_error()))?;

    let denied_read = || {
        let mut buffer = [0u8; 64];
        matches!(
            rustix::fs::getxattr(target.as_str(), &attribute, &mut buffer),
            Err(rustix::io::Errno::NODATA)
        )
    };
    let deny = Request::XattrAdd {
        namespace: namespace.clone(),
        rule: XattrRule::new(&attribute).with_read(XattrVerdict::Deny),
    };
    let allow = Request::XattrRemove {
        namespace: namespace.clone(),
        r#match: attribute.clone(),
    };

    drop(site.control_call(Class::Rules, &deny, &[ErrorCode::AlreadyExists])?);
    let denied = site.wait_within(
        Class::Rules,
        generation,
        format!("xattr {attribute} on {target} remained readable under deny-read rule"),
        denied_read,
    );
    drop(site.control_call(Class::Rules, &allow, &[ErrorCode::NotFound])?);
    denied?;

    tolerating(rustix::fs::removexattr(target.as_str(), &attribute))
}

fn listeners(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let State::Listeners(held) = state else {
        unreachable!("a listener worker carries the endpoints it added");
    };
    held.retain(|endpoint| {
        matches!(
            remove_listener(site, endpoint),
            Err(RemovalFailure::Unreachable)
        )
    });

    let generation = site.server_generation();
    let reserved = spare_port()?;
    let address = reserved.address;
    let Some(Reply::Listener { listener }) = site.control_call(
        Class::Listeners,
        &Request::ListenerAdd {
            listener: Listener::Tcp { addr: address },
        },
        &[ErrorCode::BindFailed],
    )?
    else {
        std::thread::sleep(LISTENER_CADENCE);
        return Ok(());
    };
    let endpoint = listener.endpoint;
    held.push(endpoint.clone());

    let outcome = one_listener(site, generation, &endpoint);
    if !matches!(
        remove_listener(site, &endpoint),
        Err(RemovalFailure::Unreachable)
    ) {
        held.retain(|held| *held != endpoint);
    }
    drop(reserved);
    std::thread::sleep(LISTENER_CADENCE);
    outcome
}

#[derive(Debug)]
enum RemovalFailure {
    Refused,
    Unreachable,
}

fn remove_listener(site: &Site<'_>, endpoint: &str) -> Result<(), RemovalFailure> {
    match site.control_call(
        Class::Listeners,
        &Request::ListenerRemove {
            endpoint: endpoint.to_owned(),
        },
        &[ErrorCode::NotFound],
    ) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(RemovalFailure::Refused),
        Err(_) => Err(RemovalFailure::Unreachable),
    }
}

fn one_listener(site: &Site<'_>, generation: u64, endpoint: &str) -> io::Result<()> {
    let url = endpoint_url(site, endpoint)?;
    let mut session = match wire::Session::mount(&url, site.connections) {
        Ok(session) => session,
        Err(error) => {
            if site.same_server(generation) {
                site.prove_wrong(
                    Class::Listeners,
                    format!("a listener added at {endpoint} took no connection: {error:#}"),
                );
            }
            return Err(io::Error::other(error.to_string()));
        }
    };
    let _node = session.lookup(names::SHARED).map_err(io::Error::other)?;

    if let Err(RemovalFailure::Unreachable) = remove_listener(site, endpoint) {
        return Err(io::Error::other(format!("{endpoint} could not be removed")));
    }
    if let Err(error) = session.lookup(names::SHARED)
        && site.same_server(generation)
    {
        site.prove_wrong(
            Class::Listeners,
            format!("a session accepted at {endpoint} stopped serving when the listener was removed: {error:#}"),
        );
    }
    site.wait_within(
        Class::Listeners,
        generation,
        format!("listener {endpoint} remained listed after removal"),
        || !still_listed(site, endpoint),
    )
}

fn still_listed(site: &Site<'_>, endpoint: &str) -> bool {
    matches!(
        site.control_call(Class::Listeners, &Request::ServerInfo {}, &[]),
        Ok(Some(Reply::ServerInfo { listeners, .. }))
            if listeners.iter().any(|listener| listener.endpoint == endpoint)
    )
}

fn endpoint_url(site: &Site<'_>, endpoint: &str) -> io::Result<MountUrl> {
    let address: SocketAddr = endpoint
        .parse()
        .map_err(|error| io::Error::other(format!("{endpoint} is not an address: {error}")))?;
    let mounted = site.url();
    Ok(MountUrl {
        endpoint: Endpoint::Tcp {
            host: address.ip().to_string(),
            port: address.port(),
        },
        namespace: mounted.namespace.clone(),
        subpath: mounted.subpath.clone(),
    })
}

static IN_USE: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<u16>>> =
    std::sync::LazyLock::new(std::sync::Mutex::default);

#[derive(Debug)]
struct ReservedPort {
    address: SocketAddr,
}

impl Drop for ReservedPort {
    fn drop(&mut self) {
        let was_reserved = IN_USE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.address.port());
        if !was_reserved {
            eprintln!(
                "voidport-torture: port {} was not in the reserved set when it was released",
                self.address.port()
            );
        }
    }
}

const PORT_ATTEMPTS: usize = 16;

fn spare_port() -> io::Result<ReservedPort> {
    let mut rejected = Vec::new();
    for _ in 0..PORT_ATTEMPTS {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let reserved = IN_USE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(address.port());
        if reserved {
            drop(listener);
            return Ok(ReservedPort { address });
        }
        rejected.push(listener);
    }
    Err(io::Error::other(
        "no loopback port came back that this run is not already using",
    ))
}

fn restart(site: &Site<'_>, state: &mut State) -> io::Result<()> {
    let State::Restarts { due, performed } = state else {
        unreachable!("a restart worker carries its own clock");
    };
    if !site.cadence.restart_due(due) {
        return Ok(());
    }
    let server = site
        .server
        .ok_or_else(|| io::Error::other("this run owns no server to restart"))?;
    let stop = if performed.is_multiple_of(2) {
        Stop::Graceful
    } else {
        Stop::Hard
    };
    *performed += 1;
    let attempt = *performed;

    let opened_ms = site.elapsed_ms();
    eprintln!(
        "voidport-torture: a {} restart starts at {opened_ms} ms into the run",
        stop.name()
    );
    site.outage.open(opened_ms);
    let outcome = one_restart(site, server, stop, attempt);
    site.outage.close(site.elapsed_ms());
    site.cadence.restarted(due);
    outcome
}

fn one_restart(site: &Site<'_>, server: &Supervisor, stop: Stop, attempt: u64) -> io::Result<()> {
    match stop {
        Stop::Graceful => graceful_stop(site, server)?,
        Stop::Hard => hard_stop(site, server, attempt)?,
    }
    server.start_again().map_err(io::Error::other)?;
    heal(site, server);
    Ok(())
}

fn graceful_stop(site: &Site<'_>, server: &Supervisor) -> io::Result<()> {
    let (before, stopped) = {
        let _quiet = server.quiesce();
        let before = fs::read(server.state_file());
        let stopped = server.stop(Stop::Graceful).map_err(io::Error::other)?;
        (before, stopped)
    };
    let before = before?;
    if stopped == Stopped::OnItsOwn {
        file_server_exited(site);
    }

    let after = fs::read(server.state_file())?;
    if after != before {
        site.findings.file(Violation::CrashInconsistent {
            stop: Stop::Graceful.name(),
            detail: format!(
                "the file went from {} bytes to {} bytes with no mutation in flight",
                before.len(),
                after.len()
            ),
        });
    }
    if let Err(error) = parses_as_state(&after, site.namespace().as_str()) {
        site.findings.file(Violation::CrashInconsistent {
            stop: Stop::Graceful.name(),
            detail: error,
        });
    }
    Ok(())
}

const CRASH_PROBE: &str = "torture-crash-probe";

const KILL_OFFSETS: u64 = 8;

fn kill_offset(attempt: u64) -> Duration {
    Duration::from_micros(200 * ((attempt / 2) % KILL_OFFSETS))
}

fn hard_stop(site: &Site<'_>, server: &Supervisor, attempt: u64) -> io::Result<()> {
    let socket = site.control.ok_or_else(|| {
        io::Error::other("the restart class kills the server inside a mutation of its own")
    })?;
    let namespace = site.namespace().clone();
    let probe = site.namespace_path(CRASH_PROBE);
    let _quiet = server.quiesce();

    drop(one_call(
        site,
        socket,
        &Request::RuleRemove {
            namespace: namespace.clone(),
            path: probe.clone(),
            r#match: None,
            names_file: None,
        },
    ));

    let before = fs::read(server.state_file())?;
    let publish = Request::RuleAdd {
        namespace,
        rule: Rule::new(&probe, ShareMode::Hidden),
    };
    let (sender, receiver) = sync_channel(0);
    let report_sent = move || sender.send(()).map_err(io::Error::other);
    let (stopped, inside) = std::thread::scope(|scope| {
        let mutation = scope.spawn(|| one_call_from(site, socket, &publish, report_sent));
        let on_the_wire = receiver.recv().is_ok();
        if let Some(delay) = site.cadence.kill_delay(attempt) {
            std::thread::sleep(delay);
        }
        let stopped = site.outage.record_hard_kill(|| server.stop(Stop::Hard));
        let answered = mutation
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the mutation could not be carried out")));
        (stopped, on_the_wire && answered.is_err())
    });
    match stopped.map_err(io::Error::other)? {
        Stopped::BySignal if inside => server.note_stop_inside_mutation(),
        Stopped::BySignal => {}
        Stopped::OnItsOwn => file_server_exited(site),
    }

    let after = fs::read(server.state_file())?;
    if let Err(detail) = crash_consistent(&before, &after, site.namespace().as_str(), &probe) {
        site.findings.file(Violation::CrashInconsistent {
            stop: Stop::Hard.name(),
            detail,
        });
    }
    Ok(())
}

fn one_call(site: &Site<'_>, socket: &Path, request: &Request) -> io::Result<()> {
    one_call_from(site, socket, request, || Ok(()))
}

fn one_call_from(
    site: &Site<'_>,
    socket: &Path,
    request: &Request,
    on_the_wire: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut control = site.connections.connect_control(socket)?;
    let line = serde_json::to_vec(request).map_err(io::Error::other)?;
    control.client.send_line(&line).map_err(io::Error::other)?;
    on_the_wire()?;
    drop(
        control
            .client
            .read_line()
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("the server closed without answering"))?,
    );
    Ok(())
}

fn crash_consistent(
    before: &[u8],
    after: &[u8],
    namespace: &str,
    published: &str,
) -> Result<(), String> {
    parses_as_state(after, namespace)?;
    if after == before || holds_rule(after, namespace, published) {
        return Ok(());
    }
    Err(format!(
        "it is neither the {} bytes from before the mutation nor a document holding \
         the rule {published} the mutation was publishing",
        before.len()
    ))
}

fn holds_rule(bytes: &[u8], namespace: &str, path: &str) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(document) = text.parse::<toml::Table>() else {
        return false;
    };
    document
        .get("namespaces")
        .and_then(toml::Value::as_array)
        .is_some_and(|namespaces| {
            namespaces
                .iter()
                .filter(|entry| entry.get("name").and_then(toml::Value::as_str) == Some(namespace))
                .filter_map(|entry| entry.get("rules").and_then(toml::Value::as_array))
                .flatten()
                .any(|rule| rule.get("path").and_then(toml::Value::as_str) == Some(path))
        })
}

fn parses_as_state(bytes: &[u8], namespace: &str) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|error| format!("not valid text: {error}"))?;
    let document: toml::Table = text
        .parse()
        .map_err(|error| format!("not a whole document: {error}"))?;
    let serves = document
        .get("namespaces")
        .and_then(toml::Value::as_array)
        .is_some_and(|namespaces| {
            namespaces
                .iter()
                .any(|entry| entry.get("name").and_then(toml::Value::as_str) == Some(namespace))
        });
    if serves {
        Ok(())
    } else {
        Err(format!("it no longer holds the namespace {namespace:?}"))
    }
}

fn heal(site: &Site<'_>, server: &Supervisor) {
    heal_with(site, || site.healing(server), probe_mount);
}

fn heal_with<F>(site: &Site<'_>, healing: impl Fn() -> Healing + Sync, probe: F)
where
    F: Fn(&Path) -> io::Result<()> + Sync,
{
    let roots: Vec<&Path> = site.mounts.iter().map(TortureMount::root).collect();
    heal_all_with(&roots, site.findings, site.reference, &healing, probe);
    if healing() == Healing::ServerGone {
        file_server_exited(site);
    }
}

fn file_server_exited(site: &Site<'_>) {
    site.findings.file(Violation::ServerExited {
        elapsed_ms: site.elapsed_ms(),
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Healing {
    Possible,
    Abandoned,
    ServerGone,
}

fn heal_all_with<F>(
    roots: &[&Path],
    findings: &Findings,
    reference: &Reference,
    healing: impl Fn() -> Healing + Sync,
    probe: F,
) where
    F: Fn(&Path) -> io::Result<()> + Sync,
{
    let ending = Ending::now(reference);
    std::thread::scope(|scope| {
        for root in roots {
            let (healing, probe) = (&healing, &probe);
            drop(scope.spawn(move || {
                while let Err(error) = probe(root) {
                    match healing() {
                        Healing::Abandoned | Healing::ServerGone => return,
                        Healing::Possible if ending.stalled(reference) => {
                            findings.file(Violation::MountUnhealed {
                                mountpoint: root.display().to_string(),
                                detail: error.to_string(),
                            });
                            return;
                        }
                        Healing::Possible => std::thread::yield_now(),
                    }
                }
            }));
        }
    });
}

fn probe_mount(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        drop(entry?);
    }
    let _stat = fs::metadata(root.join(names::LOCK_FILE))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::mounts::tests::{guardian, unmounted_mount};

    #[test]
    fn the_state_file_check_accepts_only_a_whole_document() {
        let whole = b"\n[server]\n\n[[namespaces]]\nname = \"torture\"\n";
        assert_eq!(parses_as_state(whole, "torture"), Ok(()));

        assert!(parses_as_state(&whole[..whole.len() - 12], "torture").is_err());
        assert!(parses_as_state(b"", "torture").is_err());
        assert!(parses_as_state(whole, "elsewhere").is_err());
    }

    #[derive(serde::Serialize)]
    struct StateDocument<'a> {
        server: Server,
        namespaces: [Namespace<'a>; 1],
    }

    #[derive(serde::Serialize)]
    struct Server {}

    #[derive(serde::Serialize)]
    struct Namespace<'a> {
        name: &'a str,
        rules: Vec<HiddenRule<'a>>,
    }

    #[derive(serde::Serialize)]
    struct HiddenRule<'a> {
        path: &'a str,
        mode: &'a str,
    }

    fn document(rules: &[&str]) -> Vec<u8> {
        let document = StateDocument {
            server: Server {},
            namespaces: [Namespace {
                name: "torture",
                rules: rules
                    .iter()
                    .map(|&path| HiddenRule {
                        path,
                        mode: "hidden",
                    })
                    .collect(),
            }],
        };
        toml::to_string(&document)
            .expect("a state document serializes")
            .into_bytes()
    }

    #[test]
    fn a_kill_inside_a_mutation_leaves_one_of_two_documents() {
        let before = document(&[]);
        let after = document(&["/tree/torture-crash-probe"]);

        assert_eq!(
            crash_consistent(&before, &before, "torture", "/tree/torture-crash-probe"),
            Ok(())
        );
        assert_eq!(
            crash_consistent(&before, &after, "torture", "/tree/torture-crash-probe"),
            Ok(())
        );

        assert!(
            crash_consistent(
                &before,
                &after[..after.len() - 12],
                "torture",
                "/tree/torture-crash-probe"
            )
            .is_err()
        );
        assert!(
            crash_consistent(
                &before,
                &document(&["/tree/somebody-elses-rule"]),
                "torture",
                "/tree/torture-crash-probe"
            )
            .is_err()
        );
    }

    #[test]
    fn the_kill_offset_walks_across_the_persist() {
        let offsets: Vec<Duration> = (0..KILL_OFFSETS * 2).map(kill_offset).collect();
        assert_eq!(offsets[0], Duration::ZERO);
        assert!(
            offsets
                .iter()
                .all(|offset| *offset < Duration::from_millis(2))
        );
        assert_eq!(
            offsets
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            usize::try_from(KILL_OFFSETS).expect("a small count")
        );
    }

    #[test]
    fn every_mount_heals_at_once_and_not_one_after_another() {
        let findings = Findings::default();
        let roots = [
            Path::new("/proc/self/fd/no-mount-here-0"),
            Path::new("/proc/self/fd/no-mount-here-1"),
            Path::new("/proc/self/fd/no-mount-here-2"),
            Path::new("/proc/self/fd/no-mount-here-3"),
        ];
        let together = Barrier::new(roots.len());
        let probes = AtomicUsize::new(0);
        let leaders = AtomicUsize::new(0);
        let meet_the_others = |_: &Path| -> io::Result<()> {
            let arrival = probes.fetch_add(1, Ordering::SeqCst);
            if together.wait().is_leader() {
                assert_eq!(
                    leaders.fetch_add(1, Ordering::Relaxed),
                    0,
                    "only one leader"
                );
            }
            assert!(arrival < roots.len(), "a mount was probed after it healed");
            Ok(())
        };

        let idle_reference = Reference::new(PathBuf::new());
        heal_all_with(
            &roots,
            &findings,
            &idle_reference,
            || Healing::Possible,
            meet_the_others,
        );

        assert_eq!(
            probes.into_inner(),
            roots.len(),
            "each mount healed at once"
        );
        assert_eq!(
            leaders.into_inner(),
            1,
            "one barrier leader released all mounts"
        );
        assert_eq!(findings.drain(), Vec::new());
    }

    #[test]
    fn only_a_mount_still_failing_past_the_stall_span_while_its_server_runs_is_filed() {
        let findings = Findings::default();
        let reference = Reference::new(PathBuf::new());
        for _ in 0..5 {
            reference.record();
        }
        let roots = [Path::new("/proc/self/fd/no-mount-here")];
        let refused = |root: &Path| -> io::Result<()> {
            reference.record();
            Err(io::Error::other(format!(
                "{} is not mounted",
                root.display()
            )))
        };

        for cut_short in [Healing::Abandoned, Healing::ServerGone] {
            heal_all_with(&roots, &findings, &reference, || cut_short, refused);
            assert_eq!(findings.drain(), Vec::new(), "{cut_short:?}");
        }

        let before_the_heal = reference.completed();
        let server_runs = || Healing::Possible;
        heal_all_with(&roots, &findings, &reference, server_runs, refused);
        assert_eq!(
            findings.drain(),
            [Violation::MountUnhealed {
                mountpoint: "/proc/self/fd/no-mount-here".to_owned(),
                detail: "/proc/self/fd/no-mount-here is not mounted".to_owned(),
            }]
        );
        assert!(
            reference.completed() >= 2 * before_the_heal,
            "the mount was filed before the span of the reference had passed"
        );
    }

    #[test]
    fn a_server_that_exits_while_its_mounts_heal_is_filed_as_exited() {
        let urls = ["voidport://127.0.0.1:9000/@one".to_owned()];
        let connections = Arc::new(Connections::default());
        let fleet = Fleet::new(
            &urls,
            Path::new("/proc/self/fd"),
            guardian(),
            Arc::clone(&connections),
        )
        .expect("a parseable URL");
        let mounts = [unmounted_mount(
            PathBuf::from("/proc/self/fd/no-mount-here"),
            fleet.url(0).clone(),
        )];
        let findings = Findings::default();
        let outage = Outage::default();
        let idle_reference = Reference::new(PathBuf::new());
        let stop = AtomicBool::new(false);
        let site = Site {
            mounts: &mounts,
            fleet: &fleet,
            index: 0,
            seed: Seed::default(),
            server: None,
            control: None,
            findings: &findings,
            connections: &connections,
            outage: &outage,
            reference: &idle_reference,
            started: Instant::now(),
            cadence: Cadence::EachOperation,
            stop: &stop,
        };
        let checks = AtomicUsize::new(0);
        let exits_at_the_second_check = || {
            if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                Healing::Possible
            } else {
                Healing::ServerGone
            }
        };
        let refused = |root: &Path| -> io::Result<()> {
            Err(io::Error::other(format!(
                "{} is not mounted",
                root.display()
            )))
        };

        heal_with(&site, exits_at_the_second_check, refused);

        let filed = findings.drain();
        assert!(
            matches!(filed.as_slice(), [Violation::ServerExited { .. }]),
            "{filed:?}"
        );
    }

    #[test]
    fn a_worker_takes_its_url_from_the_mount_it_works_through() {
        let urls = [
            "voidport://127.0.0.1:9000/@one".to_owned(),
            "voidport+vsock://1:9001/@two".to_owned(),
        ];
        let connections = Arc::new(Connections::default());
        let fleet = Fleet::new(
            &urls,
            Path::new("/proc/self/fd"),
            guardian(),
            Arc::clone(&connections),
        )
        .expect("two parseable URLs");
        let mounts: Vec<TortureMount> = (0..3)
            .map(|index| {
                unmounted_mount(
                    PathBuf::from(format!("/proc/self/fd/mnt-{index}")),
                    fleet.url(index).clone(),
                )
            })
            .collect();
        let findings = Findings::default();
        let outage = Outage::default();
        let reference = Reference::new(PathBuf::new());
        let stop = AtomicBool::new(false);

        for index in 0..6 {
            let site = Site {
                mounts: &mounts,
                fleet: &fleet,
                index,
                seed: Seed::default(),
                server: None,
                control: None,
                findings: &findings,
                connections: &connections,
                outage: &outage,
                reference: &reference,
                started: Instant::now(),
                cadence: Cadence::EachOperation,
                stop: &stop,
            };
            let mine = &mounts[mount_index(index, mounts.len())];
            assert_eq!(site.url(), mine.url(), "worker {index}");
            assert_eq!(site.mount(), mine.root(), "worker {index}");
            assert_eq!(site.namespace(), &mine.url().namespace, "worker {index}");
        }

        assert_ne!(
            mounts[mount_index(3, mounts.len())].url(),
            fleet.url(3),
            "three mounts over two URLs part company at the fourth worker"
        );
    }
}
