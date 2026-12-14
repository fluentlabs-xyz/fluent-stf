# Offline Fluent STF fixtures

These are **synthetic mainnet-rule blocks**, not blocks downloaded from Fluent.
They exercise the production `EthClientExecutor` without RPC, Nitro, DA services,
or a running node. The fixed signing key (`01` repeated 32 times) is public test
material and must never hold real funds.

| Fixture | Transactions | Expected behavior |
| --- | ---: | --- |
| empty | 0 | Empty block and unchanged storage |
| transfer-1 | 1 | Signed value transfer, gas, nonce and balances |
| transfer-10 | 10 | Sequential signed transfers |
| transfer-100 | 100 | Larger sequential transfer block |
| storage-write | 1 | EVM owner runtime changes slot 0 from 7 to 42 |
| storage-revert | 1 | Reverted EVM write preserves slot value 7 |
| nested-abc | 1 | A delegates to B to C; C's write reverts, B and A continue; final A slot is 4 |
| rwasm-storage | 1 | rWasm `_exec` storage syscall changes slot 0 from 7 to 42 |

Each directory contains:

- `input.bin`: production bincode `EthClientExecutorInput`, including the signed
  block, parent header, authenticated pre-state/storage tries and required code.
- `post-state.bin`: full golden post-state trie, used only by host tests.
- `expected.json`: input/post-state SHA-256, header and bridge hashes, gas,
  receipt root, and independent storage/balance/nonce assertions.

The generator executes the signed block against an in-memory database to build
its golden result, checks explicit contract/balance/nonce effects, then replays
that witness through the production client executor. Tests freeze these outputs
and also reject corrupted state, storage, code, signatures, transaction order,
receipts and headers. Golden results never enter the proof guest.

EVM accounts use the SDK's analyzed Ethereum metadata and delegate to the EVM
runtime from the pinned mainnet genesis. That runtime bytecode is embedded in
these witnesses. Map entries are sorted during generation without changing the
production wire format, so repeated generation produces identical files.

From the repository root:

```sh
RUSTC_WRAPPER= cargo +stable test --locked -p fluent-stf-benchmarks -p rsp-client-executor -p rsp-mpt
RUSTC_WRAPPER= cargo +stable run --locked -p fluent-stf-benchmarks --features generate --bin generate-stf-fixtures
git diff --exit-code -- fixtures/stf
```

Dependencies and both genesis archives must be cached before an offline build;
`crates/primitives/build.rs` prepares mainnet and testnet even for a mainnet-only
build. After that preparation, add `--offline` to the Cargo commands. Fixture
replay and generation themselves make no network requests. These small fixtures
are regression coverage, not representative production throughput or complete
consensus/fork/bridge coverage.
