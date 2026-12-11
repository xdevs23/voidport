use zerocopy::byteorder::little_endian::{U32, U64};

use crate::macros::{wire_body, wire_struct};
use crate::opcode::Opcode;

pub mod outcome_state {
    pub const NOT_STARTED: u32 = 0;
    pub const APPLIED: u32 = 1;
    pub const REPLIED: u32 = 2;
}

wire_struct! {
    pub struct OutcomeRequest {
        pub connection_id: U64,
        pub request_id: U64,
    }
}

wire_body!(request OutcomeRequest => Opcode::Outcome);

wire_struct! {
    pub struct OutcomeResponse {
        pub state: U32,
        pub reserved: U32,
    }
}

wire_body!(response OutcomeResponse => Opcode::Outcome, pieces = Data);

wire_struct! {
    pub struct RetireRequest {
        pub connection_id: U64,
    }
}

wire_body!(request RetireRequest => Opcode::Retire);

wire_struct! {
    pub struct RetireResponse {
        pub reserved: U32,
    }
}

wire_body!(response RetireResponse => Opcode::Retire);

wire_struct! {
    pub struct CancelRequest {
        pub request_id: U64,
    }
}

wire_body!(request CancelRequest => Opcode::Cancel);

wire_struct! {
    pub struct PingRequest {
        pub reserved: U32,
    }
}

wire_body!(request PingRequest => Opcode::Ping);

wire_struct! {
    pub struct PingResponse {
        pub reserved: U32,
    }
}

wire_body!(response PingResponse => Opcode::Ping);

impl PingRequest {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reserved: U32::ZERO,
        }
    }
}

impl PingResponse {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reserved: U32::ZERO,
        }
    }
}
