use zerocopy::byteorder::little_endian::U32;

use crate::macros::{wire_body, wire_struct};
use crate::opcode::Opcode;

wire_struct! {
    pub struct SubscribeRequest {
        pub reserved: U32,
    }
}

wire_body!(request SubscribeRequest => Opcode::Subscribe);

wire_struct! {
    pub struct SubscribeResponse {
        pub reserved: U32,
    }
}

wire_body!(response SubscribeResponse => Opcode::Subscribe);

wire_struct! {
    pub struct UnsubscribeRequest {
        pub reserved: U32,
    }
}

wire_body!(request UnsubscribeRequest => Opcode::Unsubscribe);

wire_struct! {
    pub struct UnsubscribeResponse {
        pub reserved: U32,
    }
}

wire_body!(response UnsubscribeResponse => Opcode::Unsubscribe);
