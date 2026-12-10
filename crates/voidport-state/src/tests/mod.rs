// SPDX-License-Identifier: AGPL-3.0-only

mod control_listener;
mod control_service;
mod lock_persist_token;
mod mock_bridge;
mod registry_share_seed;
mod schema_and_names;

use std::error::Error;

use voidport_control::NamespaceName;

pub(crate) type TestResult = Result<(), Box<dyn Error>>;

pub(crate) fn ns_name(raw: &str) -> Result<NamespaceName, Box<dyn Error>> {
    Ok(NamespaceName::new(raw)?)
}
