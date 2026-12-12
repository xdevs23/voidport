// SPDX-License-Identifier: GPL-2.0

use voidport_proto::ops::dax::{
    MapWindowRequest, MapWindowResponse, UnmapWindowRequest, UnmapWindowResponse,
};

use super::{acknowledged_operations, Operation};
use crate::connection::ReplyTail;
use crate::session::ExtractError;

acknowledged_operations!(
    MapWindowRequest => MapWindowResponse,
    UnmapWindowRequest => UnmapWindowResponse,
);
