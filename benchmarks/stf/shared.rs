//! Core STF statement shared byte-for-byte by the native runner and SP1 guest.
use alloy_consensus::{BlockHeader, Header};
use rsp_client_executor::{
    error::ClientError, events_hash::BridgeHashes, executor::EthClientExecutor,
    io::EthClientExecutorInput,
};
use std::sync::Arc;

pub const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;

pub fn decode(bytes: &[u8]) -> bincode::Result<EthClientExecutorInput> {
    Ok(decode_witness(bytes)?.into_input())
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

pub fn decode_witness(
    bytes: &[u8],
) -> bincode::Result<
    rsp_client_executor::witness::DecodedWitness<rsp_client_executor::witness::EthPrimitives>,
> {
    rsp_client_executor::witness::decode(bytes)
}
pub fn execute_witness(
    input: rsp_client_executor::witness::DecodedWitness<
        rsp_client_executor::witness::EthPrimitives,
    >,
) -> Result<(Header, BridgeHashes), ClientError> {
    EthClientExecutor::eth(
        Arc::new(fluent_stf_primitives::fluent_chainspec()),
        input.input().custom_beneficiary,
    )
    .execute_witness(input)
}

pub fn encode_raw_witness(input: &EthClientExecutorInput) -> bincode::Result<Vec<u8>> {
    rsp_client_executor::witness::encode_raw(input)
}
