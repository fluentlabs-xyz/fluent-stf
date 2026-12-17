use fluent_stf_benchmarks::{
    fixture::{self, Fixture},
    shared,
};
use rsp_client_executor::witness::{self, EthPrimitives};
#[test]
fn raw_and_legacy_blocks_have_identical_state_receipts_and_gas() {
    for name in
        ["empty", "transfer-10", "nested-abc", "rwasm-storage", "storage-write", "storage-revert"]
    {
        let fixture = Fixture::load(&fixture::root().join(name)).unwrap();
        let input = fixture.input().unwrap();
        let raw = witness::encode_raw(&input).unwrap();
        let decoded = witness::decode::<EthPrimitives>(&raw).unwrap();
        assert_eq!(decoded.input(), &input);
        assert_eq!(shared::decode(&fixture.bytes).unwrap(), input);
        let (header, bridge) = shared::execute_witness(decoded).unwrap();
        fixture.expected.check(&header, &bridge).unwrap();
    }
}
#[test]
fn raw_witness_rejects_bad_version_truncation_and_trailing_data() {
    let fixture = Fixture::load(&fixture::root().join("rwasm-storage")).unwrap();
    let raw = witness::encode_raw(&fixture.input().unwrap()).unwrap();
    let mut bad = raw.clone();
    bad[witness::MAGIC.len()] = 2;
    assert!(witness::decode::<EthPrimitives>(&bad).is_err());
    let mut bad = raw.clone();
    bad.push(0);
    assert!(witness::decode::<EthPrimitives>(&bad).is_err());
    for length in [0, 7, 8, 9, raw.len() - 1] {
        assert!(witness::decode::<EthPrimitives>(&raw[..length]).is_err());
    }
}

#[test]
fn changed_code_still_requires_the_state_committed_hash() {
    let fixture = Fixture::load(&fixture::root().join("rwasm-storage")).unwrap();
    let mut raw = witness::encode_raw(&fixture.input().unwrap()).unwrap();
    let at = raw.windows(2).position(|w| w == [0xef, 0x52]).unwrap();
    raw[at] ^= 1;
    let result = std::panic::catch_unwind(|| {
        witness::decode::<EthPrimitives>(&raw).map(shared::execute_witness)
    });
    assert!(matches!(result, Err(_) | Ok(Err(_)) | Ok(Ok(Err(_)))));
}
