# Raw bytecode witnesses

`rsp_client_executor::witness` adds a versioned transport for the existing core STF input.
The header is eight bytes `FSTFWIT\0`, followed by version byte `1`. The body retains the
legacy block, headers, parent trie state, beneficiary and tracking fields; bytecodes carry
original raw bytes instead of serialized parsed modules. REVM's existing serde and persisted
representations are unchanged. Existing unversioned witnesses remain accepted by `decode`.
Unknown versions and trailing bytes are rejected.

The input cap is 256 MiB, with at most 4,096 code entries and 12 MiB per code. Raw code lengths
are checked before allocating owned copies. rWasm encoding uses the bounded Fluentbase
`VerifiedCode` constructor. This checks exact raw identity and decoding, not chain admission.
Execution still requires the parent-state account's code hash, existing ownership routing,
gas rules, rollback and module-admission policy.

```rust,ignore
let raw = rsp_client_executor::witness::encode_raw(&legacy_input)?;
let witness = rsp_client_executor::witness::decode(&raw)?;
let result = executor.execute_witness(witness)?;
```

`execute_witness` keeps verified code in a scoped root catalogue, allowing hash reuse for
identical immutable allocations and compatible executors to use `execute_verified`. It restores
any outer scope after return or unwind. `into_input()` supports consumers of the original input
API; it drops the optimization catalogue while preserving execution semantics.

The production SP1 client accepts both formats. Hosts can opt into `encode_raw`; existing host
serialization and the legacy `execute` API continue to work. The native/zkVM offline fixture
suite checks the same headers, state/receipt roots, gas and rollback under both representations.
