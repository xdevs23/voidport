// SPDX-License-Identifier: GPL-3.0-only

pub mod worker;

use std::path::Path;

use voidport_control::client::{Client, ClientError, Closer};
use voidport_control::{ControlError, Reply, Request, Response};

pub use worker::{Command, StopError, Worker};

#[derive(Debug)]
pub struct Session {
    client: Client,
}

impl From<Client> for Session {
    fn from(client: Client) -> Self {
        Self { client }
    }
}

impl Session {
    pub fn connect(socket: &Path) -> Result<Self, ClientError> {
        Client::connect(socket).map(|client| Self { client })
    }

    pub fn call(&mut self, request: &Request) -> Result<Result<Reply, ControlError>, ClientError> {
        let answer = self.client.call(request)?;
        Ok(match answer.response {
            Response::Ok { result } => Ok(result),
            Response::Error { error } => Err(error),
        })
    }

    #[must_use]
    pub fn socket(&self) -> &Path {
        self.client.socket()
    }

    #[must_use]
    pub(crate) fn closer(&self) -> Closer {
        self.client.closer()
    }
}
