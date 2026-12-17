use crate::shared;
use alloy_consensus::{BlockHeader, Header};
use alloy_primitives::{Address, B256, U256};
use anyhow::{ensure, Context, Result};
use rsp_client_executor::{events_hash::BridgeHashes, io::EthClientExecutorInput};
use rsp_mpt::EthereumState;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/stf")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCheck {
    pub address: Address,
    pub slot: U256,
    pub value: U256,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountCheck {
    pub address: Address,
    pub balance: U256,
    pub nonce: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub name: String,
    pub description: String,
    pub synthetic: bool,
    pub chain_id: u64,
    pub transactions: usize,
    pub input_sha256: String,
    pub post_state_sha256: String,
    pub parent_hash: B256,
    pub block_hash: B256,
    pub state_root: B256,
    pub receipts_root: B256,
    pub gas_used: u64,
    pub withdrawal_hash: B256,
    pub deposit_hash: B256,
    pub storage: Vec<StorageCheck>,
    pub accounts: Vec<AccountCheck>,
}
impl Expected {
    pub fn public_values(&self) -> Vec<u8> {
        [
            self.parent_hash.as_slice(),
            self.block_hash.as_slice(),
            self.withdrawal_hash.as_slice(),
            self.deposit_hash.as_slice(),
        ]
        .concat()
    }
    pub fn check(&self, header: &Header, bridge: &BridgeHashes) -> Result<()> {
        ensure!(header.hash_slow() == self.block_hash, "block hash mismatch");
        ensure!(header.state_root() == self.state_root, "state root mismatch");
        ensure!(header.receipts_root() == self.receipts_root, "receipt root mismatch");
        ensure!(header.gas_used() == self.gas_used, "gas used mismatch");
        ensure!(
            shared::public_values(header, bridge).as_slice() == self.public_values(),
            "public values mismatch"
        );
        Ok(())
    }
}

pub struct Fixture {
    pub bytes: Vec<u8>,
    pub expected: Expected,
    pub post_state: EthereumState,
}
impl Fixture {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path.join("input.bin")).context("fixture input")?;
        let expected: Expected = serde_json::from_slice(&fs::read(path.join("expected.json"))?)?;
        ensure!(sha256(&bytes) == expected.input_sha256, "fixture input checksum mismatch");
        let post = fs::read(path.join("post-state.bin"))?;
        ensure!(sha256(&post) == expected.post_state_sha256, "post-state checksum mismatch");
        let post_state: EthereumState = bincode::deserialize(&post)?;
        ensure!(post_state.state_root() == expected.state_root, "golden post-state root mismatch");
        let input = shared::decode(&bytes)?;
        ensure!(
            input.current_block.body.transactions.len() == expected.transactions,
            "transaction count mismatch"
        );
        ensure!(
            input.current_block.header.hash_slow() == expected.block_hash,
            "fixture header hash mismatch"
        );
        ensure!(
            input.current_block.header.parent_hash == expected.parent_hash,
            "fixture parent hash mismatch"
        );
        Ok(Self { bytes, expected, post_state })
    }
    pub fn input(&self) -> Result<EthClientExecutorInput> {
        Ok(shared::decode(&self.bytes)?)
    }
}

pub fn names() -> Result<Vec<String>> {
    let mut names = fs::read_dir(root())?
        .filter_map(|p| p.ok())
        .filter(|p| p.path().join("input.bin").is_file())
        .map(|p| p.file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    Ok(names)
}
