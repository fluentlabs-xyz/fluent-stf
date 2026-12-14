//! Core STF statement shared byte-for-byte by the native runner and SP1 guest.
use alloy_consensus::{BlockHeader, Header};
use bincode::Options;
use rsp_client_executor::{
    error::ClientError, events_hash::BridgeHashes, executor::EthClientExecutor,
    io::EthClientExecutorInput,
};
use std::sync::Arc;

pub const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;

pub fn decode(bytes: &[u8]) -> bincode::Result<EthClientExecutorInput> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_INPUT_BYTES)
        .deserialize(bytes)
}

/// Same chain configuration and executor as the production client; no expected output enters here.
pub fn execute(input: EthClientExecutorInput) -> Result<(Header, BridgeHashes), ClientError> {
    EthClientExecutor::eth(
        Arc::new(fluent_stf_primitives::fluent_chainspec()),
        input.custom_beneficiary,
    )
    .execute(input)
}

/// The production SP1 client's four-word STF prefix, without DA/blob words.
pub fn public_values(header: &Header, bridge: &BridgeHashes) -> [u8; 128] {
    let mut out = [0; 128];
    out[..32].copy_from_slice(header.parent_hash().as_slice());
    out[32..64].copy_from_slice(header.hash_slow().as_slice());
    out[64..96].copy_from_slice(bridge.withdrawal_hash.as_slice());
    out[96..].copy_from_slice(bridge.deposit_hash.as_slice());
    out
}
