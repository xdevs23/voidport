// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

mod actors;

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{IoPool, MemoryCoordinator, MemoryHandle};
use voidport_host::MetadataError;
use voidport_socket::HandedUnixSocket;
use voidport_state::{
    BindError, ControlSocket, Environment, InstanceLock, KeyError, LoadError, LockError,
    PersistError, RecordHome, ServerChecked, Signer, StateConfig, StateDocument, StateService,
    containing_directory, create_if_missing, load, load_server, persist, sweep_orphans, validate,
};
use voidport_transport::holder::LockDescriptors;
use voidport_transport::{
    DataListeners, Handed, Holder, ListenerError, ListenerSockets, SocketsError, reconcile,
};

use self::actors::DaemonActors;
use crate::control::service::{SERVER_VERSION, Service};
use crate::data::plane::DataPlane;
use crate::holder::Held;
use crate::seed::{Seed, SeedError};

pub const SEEDED_CONTROL_SOCKET: &str = "control.sock";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonConfig {
    pub state_file: PathBuf,
    pub control_socket: Option<PathBuf>,
    pub seed: Option<Seed>,
    pub log_file: Option<PathBuf>,
    pub worker_program: Option<PathBuf>,
}

impl DaemonConfig {
    #[must_use]
    pub fn new(state_file: impl Into<PathBuf>) -> Self {
        Self {
            state_file: state_file.into(),
            control_socket: None,
            seed: None,
            log_file: None,
            worker_program: None,
        }
    }

    #[must_use]
    pub fn with_control_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.control_socket = Some(path.into());
        self
    }

    #[must_use]
    pub fn with_seed(mut self, seed: Seed) -> Self {
        self.seed = Some(seed);
        self
    }

    #[must_use]
    pub fn with_log_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.log_file = Some(path.into());
        self
    }

    #[must_use]
    pub fn with_worker_program(mut self, path: impl Into<PathBuf>) -> Self {
        self.worker_program = Some(path.into());
        self
    }
}

/// # Errors
/// Returns a [`StartupError`] naming the step that failed.
pub fn acquire(config: &DaemonConfig) -> Result<(Held, StateDocument), StartupError> {
    let lock = InstanceLock::acquire(&config.state_file)?;
    if create_if_missing(&lock)? {
        tracing::info!(
            state_file = %config.state_file.display(),
            "created empty state file"
        );
    }
    sweep_orphans(&lock)?;
    let mut document = load_server(&config.state_file)?;
    if let Some(seed) = &config.seed {
        let socket = seeded_control_socket(config)?;
        document = apply_seed(seed, socket.as_deref(), document, &config.state_file)?;
    }
    let document = document.into_document();
    let control = ControlSocket::bind(&control_socket(config, &document))?;
    let (lock_path, sidecar, state_inode) = lock.into_parts();
    let lock_fds = LockDescriptors::new(lock_path, sidecar, state_inode);
    let held = Held::bind(lock_fds, control, &document.server.listeners)?;
    Ok((held, document))
}

pub struct Daemon {
    service: Arc<Service>,
    state: StateService,
    control: HandedUnixSocket,
    data: DataListeners<DataPlane>,
    actors: DaemonActors,
    lock: LockDescriptors,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon").finish_non_exhaustive()
    }
}

impl Daemon {
    /// # Errors
    /// Returns a [`StartupError`] naming the step that failed.
    pub async fn start_on(
        config: &DaemonConfig,
        handed: Handed,
        holder: Holder,
        memory: (MemoryHandle, MemoryCoordinator),
    ) -> Result<Self, StartupError> {
        let (memory, memory_coordinator) = memory;
        let Handed {
            lock,
            control,
            listeners,
        } = handed;
        let io_pool = IoPool::new().map_err(StartupError::Runtime)?;
        let environment = Environment::for_state_file(&config.state_file);
        let loaded = load(&config.state_file, &environment)?;
        let record_home =
            RecordHome::for_state_file(&config.state_file).map_err(StartupError::RecordHome)?;
        let sockets: Arc<dyn ListenerSockets> = Arc::new(holder);
        let entries = loaded.document.server.listeners.clone();
        let reconciling = Arc::clone(&sockets);
        let listeners = io_pool
            .spawn(move || reconcile(reconciling.as_ref(), listeners, &entries))
            .await
            .map_err(|err| StartupError::Runtime(io::Error::other(err)))??;

        let signer = Signer::load(loaded.document.server.signing_key.as_deref())?;
        let state_config = StateConfig::new(
            &config.state_file,
            control.path(),
            environment,
            config.log_file.clone(),
            SERVER_VERSION,
        );
        let (service, state, data, actors) = DaemonActors::start(
            (state_config, config.worker_program.clone()),
            loaded,
            signer,
            record_home,
            listeners,
            sockets,
            (io_pool, memory, memory_coordinator),
        )
        .await?;
        Ok(Self {
            service,
            state,
            control,
            data,
            actors,
            lock,
        })
    }

    #[must_use]
    pub fn service(&self) -> Arc<Service> {
        Arc::clone(&self.service)
    }

    #[must_use]
    pub fn control_socket(&self) -> &Path {
        self.control.path()
    }

    /// # Errors
    /// Returns an error if the bound control socket cannot be handed to the async reactor.
    pub async fn serve(self, shutdown: impl Future<Output = ()> + Send) -> io::Result<()> {
        let Self {
            service: _service,
            state,
            control,
            data,
            actors,
            lock,
        } = self;
        let (stop, _) = watch::channel(false);
        let (control_stop, data_stop) = (stop.subscribe(), stop.subscribe());
        let signal = async move {
            shutdown.await;
            stop.send_modify(|stopped| *stopped = true);
        };
        let control_fut = voidport_state::serve(control, state, stopped(control_stop));
        let data_fut = data.serve(stopped(data_stop));
        let (control_res, (), ()) = tokio::join!(control_fut, data_fut, signal);
        actors.stop().await;
        drop(lock);
        control_res
    }
}

fn apply_seed(
    seed: &Seed,
    control_socket: Option<&Path>,
    document: ServerChecked,
    state_file: &Path,
) -> Result<ServerChecked, StartupError> {
    let mut seeded = document.document().clone();
    if !seed.apply(&mut seeded, control_socket)? {
        tracing::info!(
            namespace = seed.namespace().as_str(),
            directory = %seed.directory().display(),
            "state file already holds this share",
        );
        return Ok(document);
    }
    let seeded = ServerChecked::check(seeded)?;
    drop(validate(&seeded, &Environment::for_state_file(state_file))?);
    match persist(seeded.document(), state_file) {
        Ok(()) => {}
        Err(PersistError::Committed { path, source }) => tracing::warn!(
            directory = %path.display(),
            %source,
            "seeded state written, but directory fsync failed",
        ),
        Err(source) => return Err(source.into()),
    }
    tracing::info!(
        namespace = seed.namespace().as_str(),
        directory = %seed.directory().display(),
        "seeded state file",
    );
    Ok(seeded)
}

fn control_socket(config: &DaemonConfig, document: &StateDocument) -> PathBuf {
    config
        .control_socket
        .clone()
        .or_else(|| document.server.control_socket.clone())
        .unwrap_or_else(|| PathBuf::from(voidport_control::DEFAULT_CONTROL_SOCKET))
}

fn seeded_control_socket(config: &DaemonConfig) -> Result<Option<PathBuf>, StartupError> {
    if config.control_socket.is_some() {
        return Ok(None);
    }
    let directory = containing_directory(&config.state_file);
    let directory =
        std::path::absolute(directory).map_err(|source| StartupError::SeededSocket {
            directory: directory.to_path_buf(),
            source,
        })?;
    Ok(Some(directory.join(SEEDED_CONTROL_SOCKET)))
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartupError {
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Persist(#[from] PersistError),
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error(transparent)]
    Seed(#[from] SeedError),
    #[error("cannot resolve {directory} to place seeded control socket beside state file")]
    SeededSocket {
        directory: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    SigningKey(#[from] KeyError),
    #[error(transparent)]
    Bind(#[from] BindError),
    #[error(transparent)]
    Listener(#[from] ListenerError),
    #[error(transparent)]
    Sockets(#[from] SocketsError),
    #[error("cannot prepare metadata record directory")]
    RecordHome(#[source] MetadataError),
    #[error("failed to start state service")]
    StateService(#[source] MetadataError),
    #[error("failed to initialize daemon runtime")]
    Runtime(#[source] io::Error),
}

async fn stopped(mut stop: watch::Receiver<bool>) {
    if stop.wait_for(|stopped| *stopped).await.is_err() {
        tracing::trace!("stop watch closed before signal");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(configured: Option<&str>) -> StateDocument {
        let mut document = StateDocument::default();
        document.server.control_socket = configured.map(PathBuf::from);
        document
    }

    #[test]
    fn the_command_line_names_the_control_socket_before_the_state_file_does() {
        let config = DaemonConfig::new("state.toml").with_control_socket("/run/flag.sock");
        assert_eq!(
            control_socket(&config, &document(Some("/run/configured.sock"))),
            PathBuf::from("/run/flag.sock"),
        );
        assert_eq!(
            control_socket(
                &DaemonConfig::new("state.toml"),
                &document(Some("/run/configured.sock"))
            ),
            PathBuf::from("/run/configured.sock")
        );
        assert_eq!(
            control_socket(&config, &document(None)),
            PathBuf::from("/run/flag.sock")
        );
    }

    #[test]
    fn a_seeded_launch_places_its_control_socket_beside_the_state_file()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            seeded_control_socket(&DaemonConfig::new("/srv/voidport/state.toml"))?,
            Some(PathBuf::from("/srv/voidport/control.sock"))
        );
        let Some(relative) = seeded_control_socket(&DaemonConfig::new("state.toml"))? else {
            return Err("a launch with no flag seeds a socket".into());
        };
        assert!(relative.is_absolute(), "{}", relative.display());
        assert_eq!(
            relative,
            std::env::current_dir()?.join(SEEDED_CONTROL_SOCKET)
        );
        assert_eq!(
            seeded_control_socket(
                &DaemonConfig::new("/srv/voidport/state.toml")
                    .with_control_socket("/run/flag.sock")
            )?,
            None
        );
        Ok(())
    }

    #[test]
    fn a_server_nothing_named_a_socket_for_uses_the_compiled_default() {
        assert_eq!(
            control_socket(&DaemonConfig::new("state.toml"), &document(None)),
            PathBuf::from(voidport_control::DEFAULT_CONTROL_SOCKET)
        );
    }
}
