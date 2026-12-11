use std::path::PathBuf;

#[cfg(feature = "client")]
use crate::client::Client;

pub const DEFAULT_CONTROL_SOCKET: &str = "/run/voidport/control.sock";

#[must_use]
pub fn user_state_directory() -> Option<PathBuf> {
    let base = match environment_path("XDG_STATE_HOME") {
        Some(base) => base,
        None => environment_path("HOME")?.join(".local").join("state"),
    };
    Some(base.join("voidport"))
}

#[must_use]
pub fn user_control_socket() -> Option<PathBuf> {
    Some(user_state_directory()?.join(CONTROL_SOCKET_NAME))
}

#[must_use]
pub fn default_control_sockets() -> Vec<PathBuf> {
    user_control_socket()
        .into_iter()
        .chain(std::iter::once(PathBuf::from(DEFAULT_CONTROL_SOCKET)))
        .collect()
}

#[cfg(feature = "client")]
pub fn find_control_socket() -> Result<PathBuf, NoControlSocket> {
    let tried = default_control_sockets();
    match first_connectable(&tried) {
        Some(socket) => Ok(socket),
        None => Err(NoControlSocket { tried }),
    }
}

#[cfg(feature = "client")]
fn first_connectable(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|candidate| Client::connect(candidate).is_ok())
        .cloned()
}

#[cfg(feature = "client")]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("no voidport server answered on {}", listed(.tried))]
pub struct NoControlSocket {
    pub tried: Vec<PathBuf>,
}

#[cfg(feature = "client")]
fn listed(tried: &[PathBuf]) -> String {
    tried
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(" or ")
}

const CONTROL_SOCKET_NAME: &str = "control.sock";

fn environment_path(variable: &str) -> Option<PathBuf> {
    std::env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_socket_is_tried_last_and_the_per_user_one_first() {
        let candidates = default_control_sockets();
        assert_eq!(
            candidates.last(),
            Some(&PathBuf::from(DEFAULT_CONTROL_SOCKET)),
            "the system socket is the fallback, so it is tried last"
        );
        assert_eq!(
            candidates.len(),
            1 + usize::from(user_state_directory().is_some())
        );
        if let Some(user) = candidates.first().filter(|_| candidates.len() == 2) {
            assert!(user.is_absolute(), "{}", user.display());
            assert!(
                user.ends_with("voidport/control.sock"),
                "{}",
                user.display()
            );
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn the_first_socket_that_connects_wins_and_a_dead_one_is_skipped() {
        use std::os::unix::net::UnixListener;

        let directory = voidport_test_host::TempDir::new("control-lookup");
        let missing = directory.join("missing.sock");
        let stale = directory.join("stale.sock");
        let live = directory.join("live.sock");
        drop(UnixListener::bind(&stale).expect("bindable"));
        let listener = UnixListener::bind(&live).expect("bindable");

        assert_eq!(first_connectable(&[]), None);
        assert_eq!(
            first_connectable(&[missing.clone(), live.clone()]),
            Some(live.clone()),
            "a path with nothing there falls through to the next candidate"
        );
        assert_eq!(
            first_connectable(&[stale, live.clone()]),
            Some(live.clone()),
            "a socket file a dead server left behind is not a server"
        );
        assert_eq!(
            first_connectable(&[live.clone(), missing]),
            Some(live),
            "the first that connects wins"
        );

        drop(listener);
    }
}
