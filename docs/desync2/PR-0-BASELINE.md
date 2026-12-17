# Desync PR-0: frozen Desync1 references and baseline method

This is test and measurement groundwork for adding Desync2 beside Desync1. PR-0 does not change
production code. Its job is to freeze what the current Desync1 engine does and define how resource
measurements will be taken before later PRs change selection, memory or the data path.

## Frozen references

Two committed fixtures are captured from the current implementation:

- `src/tunvless/tests/desync1-baseline.txt` — every built-in Desync1 TCP and QUIC profile after
  parsing, and the full plan produced for each of the 45 TCP profiles from the fixed ClientHello in
  `tests/dsy-hello.h`. Packet descriptors, plan sizes, plan and payload hashes are recorded. The
  test supplies a deterministic `os_rand_seed()`, so profiles whose decoy depends on randomness
  still have a stable reference. Do not edit this fixture to make a later change pass: a diff is a
  change in existing Desync1 behaviour and needs its own review and justification.
- `src/tunvless/tests/desync1-memory-v3.bin` — a real `.desync` binary, version 3, produced by the
  current `dsymem` save path from a fixed training trace in `dsymemgolden.c`. It covers TCP and
  QUIC entries, host/parent/global keys, route token, wins/losses, EWMA, reasons, updated/switched
  times and host fingerprints. The test loads it at a fixed time, checks learned per-host and parent
  choices, global fallback ranking, active-learner sweep order, the 24-slot QUIC catalogue boundary,
  route-epoch hiding/restoration, checks that loading leaves the file unchanged, saves it again and
  requires byte-for-byte equality. A CRC-damaged copy must load as an empty state.

Tests:

```sh
cd src/tunvless
make out/tests/dsybaseline out/tests/dsymemgolden out/tests/dsyautoref
out/tests/dsybaseline tests/desync1-baseline.txt
out/tests/dsymemgolden tests/desync1-memory-v3.bin
out/tests/dsyautoref tests/desync1-auto-ref.txt
```

`src/tunvless/tests/dsyautoref.c` with `tests/desync1-auto-ref.txt` is a test-only oracle for the
current Desync1 Auto policy. It drives the existing `dsymem`, `dsycat` and pure `dsylearn`
helpers through deterministic scenarios and emits a canonical trace of:

- initial and post-verdict candidate order, chosen profiles and attempt budgets for TCP races;
- learned-winner fronting, the extra learned attempt, and the fallback transition after a winner
  loss;
- QUIC catalogue order, three attempts per flow and the 24-slot closure after nine failed flows;
- per-host and global concurrency permits, including the one-attempt rule when a permit is denied;
- learner token-bucket waits, queue dedup/fullness and backoff doubling/forgetting;
- `fb_silent` before/after fallback reset and epoch/clear hiding/restoring learned choices.

The oracle uses the current implementation for every ordering, permit, verdict, memory and learner
value; its small fallback decision markers mirror the branches in `dsydial.c`. PR-6 should keep
this binary/fixture as an independent reference and compare the shared policy against it rather
than deriving new expectations from the new policy. Update the fixture only for a deliberate
Desync1 policy change.

All three are normal unit tests (`make unit-test`, the sanitizer build and the cross-QEMU list).
The fixtures are test-only captures; the firmware still uses its existing compiled tables and
memory format.

Regenerate only after deliberately accepting a Desync1 behaviour change:

```sh
cd src/tunvless
make out/tests/dsybaseline out/tests/dsymemgolden out/tests/dsyautoref
out/tests/dsybaseline --emit > tests/desync1-baseline.txt
out/tests/dsymemgolden --emit > tests/desync1-memory-v3.bin
out/tests/dsyautoref --emit > tests/desync1-auto-ref.txt
```

The memory fixture is tied to the trace constants in `tests/dsymemgolden.c` and to the v3 format.
A future unified policy must import this state without changing those Desync1 decisions; this test
is the guard on the old side of that migration.

## Benchmark method

No numbers in this document are results. Thresholds are fixed only after the first reproducible
run on the target router and an agreed comparison host. Synthetic microbenchmarks, the laptop, or
the Linux VM used for unit tests must not be reported as router baseline numbers.

### Environment record

For every run record:

- router model, KeeneticOS build, kernel (`uname -a`, `/proc/version`), CPU count and RAM;
- firc package version and source commit, `tunvless` binary SHA-256;
- Entware architecture, client/host OS, link speed, security/acceleration settings that affect the
  path under test;
- whether TCP takes the kernel redirect or the TUN path, which interfaces/groups are used, and the
  number of active routes and subscribed lists;
- the load generator, command line, duration, concurrency, warmup and number of repetitions.

Start from a settled router (no active package updates or background subscription refresh), keep
the same router configuration for all compared variants, and drive load from a host other than the
router when measuring box CPU.

### Resource accounting

`src/tunvless/tests/bench/desync_resources.sh` runs a command while sampling `/proc` and reports
the summed resources of the measured Desync children, not just one PID. By default it selects
only processes whose `comm` is `tunvless` **and** whose argv contains the exact `--desync` flag;
ordinary VLESS `tunvless` tunnels do not carry that flag and are excluded. For a pinned set, set
`PROCESS_PIDS="pid pid"` instead; the script validates those PIDs at startup and then sums exactly
them. `PROCESS_NAME` and `DESYNC_CMD_ARG` override the default selector for unusual builds. Linux
and BusyBox sh/awk are sufficient.

```sh
cd src/tunvless
# Example: hold a workload for 30 seconds while an external host drives traffic.
SAMPLE_INTERVAL=1 SAMPLES_FILE=/tmp/desync-idle.tsv \
  tests/bench/desync_resources.sh d1-idle-2-tunnels sleep 30

# Example: wrap a local workload command (replace with the client used in the run).
tests/bench/desync_resources.sh d1-active iperf3 -c 192.0.2.10 -t 30
```

It prints: the selector used (`selection=desync-arg` or `explicit-pids`, plus the flag or configured
PIDs), sample count, elapsed time, maximum number of matching processes, sampled peak of the sum of
current `VmRSS`, sampled peak of the sum of per-process `VmHWM`, summed process CPU ticks and
seconds, process CPU as percent of one hardware thread, box CPU as percent of one thread and of
all threads, plus the command exit status. Raw samples can be kept with `SAMPLES_FILE`. Internal
files live in a private `mktemp -d` directory and are removed on exit.

Limits of the helper, to state in reports:

- matching processes must remain alive for the whole command; a process that exits or restarts
  during the run does not carry its CPU ticks into the final first-to-last delta;
- `peak_hwm_sum` is a sampled sum of per-process high-water marks, so it is an upper bound, not
  the peak of simultaneous RSS; use `peak_rss_sum` for simultaneous current RSS;
- the sampler runs every second and its own small cost is included in box CPU;
- it reports processes, not cgroups, kernel memory, socket buffers or per-connection allocations;
  pair it with RSS totals and, when available, the router's own memory view.

For a multi-tunnel measurement, start the required number of Desync tunnels first and check that
all expected `tunvless` PIDs are present and have distinct command lines. Report both the sum and
the per-process breakdown; a low average must not hide one tunnel consuming most resources. Repeat
with the same tunnels and load generator while changing only the setting under test.

### Scenarios to record

Take these before any Desync2 or shared-policy change and repeat affected ones afterwards. Keep raw
sample files and the exact commands beside the summary.

1. **Idle memory and CPU.** One enabled Desync tunnel and then several simultaneous Desync tunnels
   (for example 2 and 4, within the router's supported limit), with no client traffic. Wait for
   startup and learning timers to settle before sampling. Report process count, sum and per-process
   RSS/HWM, idle CPU over a fixed window.
2. **Steady first-flight relay, single tunnel.** Direct and one Desync1 tunnel under the same load;
   after connections have completed their first flight, record throughput, summed process CPU,
   CPU seconds per transferred byte and RSS at fixed concurrency. Separate upload and download if
   the load generator allows it.
3. **New connections and learning.** Load dominated by fresh names/handshakes rather than long
   transfers, with automatic strategy memory initially empty and after a populated run. Record
   connect/handshake latency distribution (median and tail), timeout/error counts, summed CPU, RSS
   and log/memory growth. Keep the load generator's own cost out of process CPU.
4. **Concurrency and many idle flows.** Repeat steady relay with several concurrent streams and
   with many open connections that are mostly idle. Report per-process RSS, summed RSS and CPU
   separately; a single aggregate number hides per-flow overhead.
5. **Several tunnels at once.** Run two or more Desync tunnels with different interfaces/marks
   under simultaneous load, then under only one active load. Capture per-process CPU/RSS and their
   sum. This is the baseline for later total-resource gates; do not assign a router-wide cap from a
   single-tunnel run.
6. **Fallback and route changes.** With the fallback configured, measure with it up and down and
   during route/epoch changes. Record connection failures, process CPU/RSS and whether learning or
   fallback traffic is misattributed to the other tunnel. This scenario is a correctness and
   accounting check, not a throughput target.

For each scenario use a fixed warmup, fixed duration, repeated alternating order of variants, and
report the distribution (median and min–max across repetitions), not one best run. Record
configuration, firmware and commit for every result.

## Target-router status

The physical Netcraze Ultra NC-1812 and MIPS router were not available for PR-0. No target baseline
numbers have been produced, and no CPU, RSS or latency threshold has been agreed. The following
remain unmeasured until someone runs the method above on those devices and records the artifacts:

- idle and active RSS/CPU of one and several `tunvless` Desync tunnels on NC-1812;
- steady relay, first-flight/learning and concurrent-flow distributions on NC-1812 and MIPS;
- multi-tunnel summed resource use under simultaneous load;
- kernel capabilities and actual wire behaviour on the target firmware, including TCP repair exit,
  raw sockets and IPv6 availability (the capability checklist belongs to the later engine PRs);
- any desynchronization effectiveness through real DPI, which needs separate network fixtures and
  must not be inferred from synthetic traffic or unit tests.

Unit tests and local Linux-VM runs validate fixtures, serialization and the resource helper only.
They are not a substitute for those measurements.
