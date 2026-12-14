use alloy_consensus::{proofs, SignableTransaction};
use alloy_primitives::{keccak256, Signature, B256, U256};
use fluent_stf_benchmarks::{
    fixture::{self, Fixture},
    shared,
};
use reth_ethereum_primitives::TransactionSigned;
use reth_trie::TrieAccount;
use rsp_client_executor::{error::ClientError, io::EthClientExecutorInput};
use std::{
    fs,
    panic::{catch_unwind, AssertUnwindSafe},
};

fn load(name: &str) -> Fixture {
    Fixture::load(&fixture::root().join(name)).unwrap()
}
fn check_case(name: &str) {
    let fixture = load(name);
    let input = fixture.input().unwrap();
    // Also cover the normal production serde round-trip, without assuming HashMap iteration order.
    assert_eq!(shared::decode(&bincode::serialize(&input).unwrap()).unwrap(), input);
    let (header, bridge) = shared::execute(input).unwrap();
    fixture.expected.check(&header, &bridge).unwrap();
    // Independent effects are frozen in the golden full post-state; its root equals the STF result.
    for check in &fixture.expected.storage {
        let trie = &fixture.post_state.storage_tries[&keccak256(check.address)];
        let value = trie
            .get_rlp::<U256>(keccak256(check.slot.to_be_bytes::<32>()).as_slice())
            .unwrap()
            .unwrap_or_default();
        assert_eq!(value, check.value, "storage effect in {name}");
    }
    for check in &fixture.expected.accounts {
        let account = fixture
            .post_state
            .state_trie
            .get_rlp::<TrieAccount>(keccak256(check.address).as_slice())
            .unwrap()
            .unwrap();
        assert_eq!(account.balance, check.balance, "balance effect in {name}");
        assert_eq!(account.nonce, check.nonce, "nonce effect in {name}");
    }
}
macro_rules! case {
    ($test:ident,$name:literal) => {
        #[test]
        fn $test() {
            check_case($name)
        }
    };
}
case!(empty_block, "empty");
case!(signed_transfer, "transfer-1");
case!(ten_signed_transfers, "transfer-10");
case!(hundred_signed_transfers, "transfer-100");
case!(evm_storage_write, "storage-write");
case!(reverted_write_preserves_storage, "storage-revert");
case!(nested_delegatecall_rolls_back_c_then_continues_b_and_a, "nested-abc");
case!(rwasm_storage_interruption, "rwasm-storage");

fn rejected(input: EthClientExecutorInput) {
    // The existing executor uses both typed errors and fail-closed guest panics for bad witnesses.
    let result = catch_unwind(AssertUnwindSafe(|| shared::execute(input)));
    assert!(!matches!(result, Ok(Ok(_))), "invalid witness was accepted");
}
#[test]
fn changed_parent_state_is_rejected() {
    let mut x = load("transfer-1").input().unwrap();
    x.parent_state.state_trie.clear();
    rejected(x);
}
#[test]
fn changed_parent_link_is_rejected() {
    let mut x = load("transfer-1").input().unwrap();
    x.current_block.header.parent_hash = B256::repeat_byte(0x44);
    rejected(x);
}
#[test]
fn changed_storage_proof_is_rejected() {
    let mut x = load("rwasm-storage").input().unwrap();
    let (_, trie) = x.parent_state.storage_tries.iter_mut().find(|(_, t)| !t.is_empty()).unwrap();
    trie.clear();
    rejected(x);
}
#[test]
fn missing_storage_trie_is_rejected() {
    let mut x = load("rwasm-storage").input().unwrap();
    x.parent_state.storage_tries.clear();
    rejected(x);
}
#[test]
fn missing_bytecode_is_rejected() {
    let mut x = load("rwasm-storage").input().unwrap();
    x.bytecodes.clear();
    rejected(x);
}
#[test]
fn changed_receipt_root_is_rejected() {
    let mut x = load("transfer-1").input().unwrap();
    x.current_block.header.receipts_root = B256::ZERO;
    rejected(x);
}
#[test]
fn changed_gas_used_is_rejected() {
    let mut x = load("transfer-1").input().unwrap();
    x.current_block.header.gas_used += 1;
    rejected(x);
}
#[test]
fn changed_final_state_is_rejected() {
    let mut x = load("transfer-1").input().unwrap();
    x.current_block.header.state_root = B256::ZERO;
    rejected(x);
}
#[test]
fn reordered_transactions_are_rejected() {
    let mut x = load("transfer-10").input().unwrap();
    x.current_block.body.transactions.swap(0, 1);
    rejected(x);
}
#[test]
fn invalid_signature_is_rejected_before_execution() {
    let mut x = load("transfer-1").input().unwrap();
    let tx = x.current_block.body.transactions[0].as_eip1559().unwrap().tx().clone();
    x.current_block.body.transactions[0] =
        TransactionSigned::Eip1559(tx.into_signed(Signature::new(U256::ZERO, U256::ZERO, false)));
    x.current_block.header.transactions_root =
        proofs::calculate_transaction_root(&x.current_block.body.transactions);
    assert!(matches!(shared::execute(x), Err(ClientError::SignatureRecoveryFailed)));
}
#[test]
fn trailing_input_bytes_are_rejected() {
    let mut bytes = load("empty").bytes;
    bytes.push(0);
    assert!(shared::decode(&bytes).is_err());
}
#[test]
fn truncated_input_is_rejected() {
    let mut bytes = load("empty").bytes;
    bytes.truncate(bytes.len() / 2);
    assert!(shared::decode(&bytes).is_err());
}
#[test]
fn fixture_checksum_detects_corruption() {
    let temp = tempfile::tempdir().unwrap();
    let dir = fixture::root().join("transfer-1");
    for name in ["input.bin", "post-state.bin", "expected.json"] {
        fs::copy(dir.join(name), temp.path().join(name)).unwrap();
    }
    let file = temp.path().join("input.bin");
    let mut bytes = fs::read(&file).unwrap();
    bytes[0] ^= 1;
    fs::write(file, bytes).unwrap();
    assert!(Fixture::load(temp.path()).err().unwrap().to_string().contains("checksum"));
}
#[test]
fn suite_has_all_expected_cases() {
    assert_eq!(
        fixture::names().unwrap(),
        [
            "empty",
            "nested-abc",
            "rwasm-storage",
            "storage-revert",
            "storage-write",
            "transfer-1",
            "transfer-10",
            "transfer-100"
        ]
    );
}
