pub mod channel;
mod launcher;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus, Output};

use self::launcher::{Grouping, Launcher, Request, Source};

const STREAMS: [RawFd; 3] = [0, 1, 2];

const STDERR: RawFd = 2;

#[derive(Debug)]
pub struct Program<'fd> {
    executable: OsString,
    arguments: Vec<OsString>,
    working_directory: Option<PathBuf>,
    clear_environment: bool,
    environment: Vec<(OsString, Option<OsString>)>,
    user: Option<u32>,
    grouping: Grouping,
    streams: [Stream<'fd>; 3],
    descriptors: BTreeMap<RawFd, BorrowedFd<'fd>>,
}

#[derive(Clone, Copy, Debug)]
pub enum Stream<'fd> {
    Null,
    Inherit,
    Piped,
    Descriptor(BorrowedFd<'fd>),
}

#[derive(Debug, thiserror::Error)]
pub enum SpawnError {
    #[error("the thread that starts the child processes could not be started")]
    Launcher(#[source] io::Error),
    #[error("the thread that starts the child processes has ended")]
    LauncherGone,
    #[error("descriptor {0} was given at the number of a standard stream")]
    StandardStream(RawFd),
    #[error("a pipe for a standard stream of the child could not be made")]
    Pipe(#[source] io::Error),
    #[error("a descriptor of the child could not be copied into the launcher")]
    Copy(#[source] io::Error),
    #[error("descriptor {0} of the child is taken in the table of the launcher")]
    Taken(RawFd),
    #[error("the program could not be started")]
    Program(#[source] io::Error),
    #[error("waiting for the program failed")]
    Wait(#[source] io::Error),
}

impl<'fd> Program<'fd> {
    #[must_use]
    pub fn current_executable() -> &'static Path {
        Path::new("/proc/self/exe")
    }

    #[must_use]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            executable: program.as_ref().to_owned(),
            arguments: Vec::new(),
            working_directory: None,
            clear_environment: false,
            environment: Vec::new(),
            user: None,
            grouping: Grouping::Inherited,
            streams: [Stream::Null; 3],
            descriptors: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn arg(mut self, argument: impl AsRef<OsStr>) -> Self {
        self.arguments.push(argument.as_ref().to_owned());
        self
    }

    #[must_use]
    pub fn args<A: AsRef<OsStr>>(mut self, arguments: impl IntoIterator<Item = A>) -> Self {
        self.arguments.extend(
            arguments
                .into_iter()
                .map(|argument| argument.as_ref().to_owned()),
        );
        self
    }

    #[must_use]
    pub fn run_through<A: AsRef<OsStr>>(
        mut self,
        wrapper: impl AsRef<OsStr>,
        arguments: impl IntoIterator<Item = A>,
    ) -> Self {
        let program = std::mem::replace(&mut self.executable, wrapper.as_ref().to_owned());
        let program_arguments = std::mem::take(&mut self.arguments);
        self.args(arguments).arg(program).args(program_arguments)
    }

    #[must_use]
    pub fn env(self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.envs([(name, value)])
    }

    #[must_use]
    pub fn envs<K: AsRef<OsStr>, V: AsRef<OsStr>>(
        mut self,
        variables: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        self.environment.extend(
            variables
                .into_iter()
                .map(|(name, value)| (name.as_ref().to_owned(), Some(value.as_ref().to_owned()))),
        );
        self
    }

    #[must_use]
    pub fn env_remove(mut self, name: impl AsRef<OsStr>) -> Self {
        self.environment.push((name.as_ref().to_owned(), None));
        self
    }

    #[must_use]
    pub fn env_clear(mut self) -> Self {
        self.clear_environment = true;
        self.environment.clear();
        self
    }

    #[must_use]
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.working_directory = Some(directory.as_ref().to_owned());
        self
    }

    #[must_use]
    pub fn uid(mut self, uid: u32) -> Self {
        self.user = Some(uid);
        self
    }

    #[must_use]
    pub fn in_new_process_group(mut self) -> Self {
        self.grouping = Grouping::NewProcessGroup;
        self
    }

    #[must_use]
    pub fn in_new_session_on_terminal(mut self) -> Self {
        self.grouping = Grouping::NewSessionOnTerminal;
        self
    }

    #[must_use]
    pub fn stdin(mut self, stream: Stream<'fd>) -> Self {
        self.streams[0] = stream;
        self
    }

    #[must_use]
    pub fn stdout(mut self, stream: Stream<'fd>) -> Self {
        self.streams[1] = stream;
        self
    }

    #[must_use]
    pub fn stderr(mut self, stream: Stream<'fd>) -> Self {
        self.streams[2] = stream;
        self
    }

    #[must_use]
    pub fn descriptor(mut self, number: RawFd, descriptor: BorrowedFd<'fd>) -> Self {
        let _replaced = self.descriptors.insert(number, descriptor);
        self
    }

    pub fn spawn(&self) -> Result<Child, SpawnError> {
        if let Some(&number) = self.descriptors.keys().find(|&&number| number <= STDERR) {
            return Err(SpawnError::StandardStream(number));
        }
        let launcher = Launcher::of_process()?;
        let [stdin, stdout, stderr] =
            std::array::from_fn(|index| prepare(self.streams[index], STREAMS[index]));
        let (stdin, stdout, stderr) = (
            stdin.map_err(SpawnError::Pipe)?,
            stdout.map_err(SpawnError::Pipe)?,
            stderr.map_err(SpawnError::Pipe)?,
        );
        let mut child = launcher.spawn(Request {
            executable: self.executable.clone(),
            arguments: self.arguments.clone(),
            working_directory: self.working_directory.clone(),
            clear_environment: self.clear_environment,
            environment: self.environment.clone(),
            user: self.user,
            grouping: self.grouping,
            streams: [stdin.0, stdout.0, stderr.0],
            descriptors: self
                .descriptors
                .iter()
                .map(|(&number, descriptor)| (number, descriptor.as_raw_fd()))
                .collect(),
        })?;
        child.stdin = stdin.1.map(|pipe| ChildStdin::from(pipe.ours));
        child.stdout = stdout.1.map(|pipe| ChildStdout::from(pipe.ours));
        child.stderr = stderr.1.map(|pipe| ChildStderr::from(pipe.ours));
        Ok(child)
    }

    pub fn status(&self) -> Result<ExitStatus, SpawnError> {
        self.spawn()?.wait().map_err(SpawnError::Wait)
    }

    pub fn output(self) -> Result<Output, SpawnError> {
        self.stdout(Stream::Piped)
            .stderr(Stream::Piped)
            .spawn()?
            .wait_with_output()
            .map_err(SpawnError::Wait)
    }
}

struct Pipe {
    theirs: OwnedFd,
    ours: OwnedFd,
}

impl Pipe {
    fn new(number: RawFd) -> io::Result<Self> {
        let (reader, writer) = io::pipe()?;
        let (theirs, ours) = if number == STREAMS[0] {
            (OwnedFd::from(reader), OwnedFd::from(writer))
        } else {
            (OwnedFd::from(writer), OwnedFd::from(reader))
        };
        Ok(Self { theirs, ours })
    }
}

fn prepare(stream: Stream<'_>, number: RawFd) -> io::Result<(Source, Option<Pipe>)> {
    Ok(match stream {
        Stream::Null => (Source::Null, None),
        Stream::Inherit => (Source::CopyIfOpen(number), None),
        Stream::Descriptor(descriptor) => (Source::Copy(descriptor.as_raw_fd()), None),
        Stream::Piped => {
            let pipe = Pipe::new(number)?;
            (Source::Copy(pipe.theirs.as_raw_fd()), Some(pipe))
        }
    })
}

pub fn start_launcher() -> Result<(), SpawnError> {
    Launcher::of_process().map(drop)
}

#[cfg(test)]
mod tests;
