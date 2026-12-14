# SP1 runtime compatibility patch

`fluentbase-runtime` is copied from Fluentbase `v1.5.1`, commit
`8b0f50cc8814b6e1dc68dce2fa6bbfa3740df446`. Its manifest resolves workspace
inheritance into explicit dependencies; `src/metrics.rs` is the only changed
source file. Its metrics code uses the existing no-op branches on
`target_os = "zkvm"`, because SP1 does not implement `std::time::Instant`.
Without this patch, contract-block execution panics before producing an STF result.

This path override applies only to the standalone benchmark guest. Runtime
execution, fuel, syscalls and caches are unchanged. The native runner and
production proof guest continue using the original pinned git dependency.
Removing the whole `std` feature is insufficient: the SDK crypto adapter requires
runtime std support. Replace this copy when a pinned upstream release offers the
same clock guard, and keep the block regression/proof checks when doing so.
