# Resource benchmark evidence and method

Historical owner-accepted narrow scope (2026-12-06, disposable same-host
public HTTP): Node compiled Debian comparator peak RSS 92.74 MiB and sampled
working set 41.55 MiB; Rust 18.84 MiB and 4.68 MiB. Exact Alpine Node comparator
and full matched authenticated React/MCP/Go workload remain unverified.
Rust-only connected observation: 21.54 MiB RSS / 5.43 MiB working set.
Pre-cleanup optimized runtime short observation: 28.33 MiB RSS / 12.23 MiB
working set, 33 samples over 4.84 seconds. These are workload-specific
observations, not current B05 RAM measurements or production capacity.

Final acceptance should measure the exact optimized candidate in a private
container, same host/limits, no compiler, recorded image and binary hashes,
warmup, startup, idle, authenticated browser/MCP and real Go connection.
Record RSS, cgroup memory/working set, CPU, sample interval and latency;
do not equate RSS and cgroup accounting. Targets: RSS <=35 MiB and sampled
container working set <=60 MiB on the defined workload. Long-running and
matched authenticated benchmark remain separate limits.
Historical logs are indexed in DEVELOPMENT_PLAN.md and the B05 archive.
