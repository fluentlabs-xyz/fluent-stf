# Fluent STF benchmarks

Native CPU execution and SP1 run the same checked-in [offline blocks](../../fixtures/stf/README.md).
Both call the same `shared.rs` implementation of the production client executor.
The SP1 guest receives only `input.bin`; expected outputs and the golden post-state
stay on the host. There is no OpenVM backend in this suite.

This measures **core STF**: authenticated witness setup, signature recovery,
Fluent execution, receipt/gas validation, state-root update and bridge hashing.
It excludes production Brotli/DA/blob/KZG verification, Nitro and RPC collection.
The public output is the production client's 128-byte STF prefix:
`parent_hash || block_hash || withdrawal_hash || deposit_hash`.
This benchmark guest has its own ELF and verification key; it is not the
production DA proof program.

## Run

From this directory, after preparing the normal Rust dependencies and genesis
cache (see the fixture README):

```sh
RUSTC_WRAPPER= make test
RUSTC_WRAPPER= make bench-native
RUSTC_WRAPPER= make bench-execute SAMPLES=1
RUSTC_WRAPPER= make bench SAMPLES=1 THREADS=8
```

SP1 requires the v6 `cargo prove`/Succinct toolchain. The guest uses the production
client's SP1 SDK version and crypto/revm patches, with its own checked-in lock.
A [guest-only runtime patch](sp1/patches/README.md) disables wall-clock metrics
on the zkVM target; contract execution otherwise panics on `Instant::now`.
Builds finish before samples start. SP1 features are optional, so fixture tests
and native benchmarks need neither the SP1 toolchain nor a node/RPC service.
After dependency/genesis preparation, Cargo builds can also use `--offline`.

Select cases or reuse built binaries directly:

```sh
python3 run.py --cases transfer-10 nested-abc --samples 3 --threads 8 \
  --output ../../artifacts/stf-bench/my-run
```

`run.py` refuses to overwrite a run directory. Each sample/backend is a fresh
process. It records input/ELF hashes, dependency-lock hashes, revision, worker
settings, machine information, individual samples and medians. A proof run saves
a real compressed SP1 CPU receipt and verifies it again in a separate process;
verification also checks that changing the public statement is rejected.
No network prover, mock proof or experimental verification bypass is used.
`--execute-only` explicitly produces no proof. `--native-only` runs ordinary CPU
execution only. Proofs/logs/reports live under ignored `artifacts/stf-bench/`.

## Timing boundaries

- Native `execution_ms`: witness decoding and core STF including chain
  configuration. Fixture file I/O, checksums and golden-data checks are
  reported separately as `loading_ms`.
- SP1 `execution_ms`: RV64 execution, including guest witness decoding and
  core STF. This is diagnostic execution, not proving.
- SP1 `proving_ms`: actual compressed proving, including execution and recursion;
  prover initialization and ELF setup/key generation are separate fields.
- SP1 `verification_ms`: cryptographic verification only. Independent verification
  has its own fresh-process row; file loading/setup is outside that field.
- `process_wall_ms` includes process startup and all of the above for that row.

The native executor uses the same rWasm interpreter path as the SP1 guest, with
no Wasmtime feature. It is not a native EVM interpreter shortcut. The host SDK
may resolve newer compatible SP1 internal crates than its pinned facade; both
lock files and the circuit version are recorded rather than inferred from the
facade version. Small synthetic blocks establish correctness and fixed costs;
they do not establish production throughput.
