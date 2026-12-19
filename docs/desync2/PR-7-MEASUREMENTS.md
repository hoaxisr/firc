# Desync2 PR-7: measurement harness, budgets and device runbook

Status: **harness + runbook with pre-device software-gate evidence; no device, QEMU-system
or PR-7 acceptance run is claimed.**
This document covers the PR-7 measurement scripts under
`src/tunvless/tests/bench/desync2/` and this runbook, covering the measurement/acceptance
surface of `PR-6-7_IMPLEMENTATION_MAP.md` §3.10 (M1-M5) and WP9.  The original harness commit
`743e19e` changed no production source, existing test, Makefile, CI workflow, existing docs or
PR-0 oracle/fixture; the PR-7 branch also carries the D2 active probe/P1 probe-only/lazy-learner
code and the cross-QEMU CI test-list change described in §5.0.1.

No physical NC-1812 ARM64/Cortex-A73 device, no MIPS/MIPSEL 3.4 router and no QEMU-system
guest has been used to produce measurements for this document.  **Every device/QEMU scenario
below is `UNRUN` / pending**; no device or QEMU-system measurements are recorded.  The only
numeric values in this file are the map's structural budgets/caps, fixed fixture/provenance
hashes, and host-only software-gate test/stress counts and `sizeof` notes in §5.0.1.  The
production Auto default remains legacy D1 behind `FIRC_DESYNC_POLICY=1` (unset = legacy);
switching the default is a separate commit only after PR-7 probe-only/device/RSS gates pass.

## 1. Harness files and relationship to the PR-0 benchmark script

| File | Purpose |
| --- | --- |
| `src/tunvless/tests/bench/desync2/sampler.sh` | Per-PID/per-thread Linux `/proc` sampler with restart handling: selects matching processes by comm and optional exact argv flag, accounts CPU per `PID+starttime` lifetime, records per-sample RSS/HWM/threads/fds sums/maxima, box CPU and peaks as key=value summary plus optional raw TSV files. POSIX sh + BusyBox/POSIX awk; no python, no root. |
| `src/tunvless/tests/bench/desync2/manifest.sh` | Provenance generator: `manifest.sh <outdir> [binary paths...]` writes `manifest.txt` with UTC time, host/kernel/arch/endianness, git HEAD, `/proc` cpu/memory, harness script hashes, optional PR-0 script hash, config/binary hashes, effective selector/interval and explicit `target_device_acceptance`/`DEVICE_LABEL` note. |
| `src/tunvless/tests/bench/desync2/run_scenario.sh` | Scenario orchestrator: `run_scenario.sh <label> -- <command...>` creates a timestamped artifact dir, calls `manifest.sh`, runs optional `COUNTERS_CMD` before/after, runs `sampler.sh` in the background, runs the workload directly (`command.log`) or through the external PR-0 script (`pr0-resources.txt`), stops the sampler, writes `exit.txt`, cleans up on INT/TERM. |
| `src/tunvless/tests/bench/desync2/selftest.sh` | Self-contained POSIX sh test of sampler, manifest and run_scenario against synthetic `PROC_ROOT` fixtures and a temporary PR-0 stub executable; reports PASS/FAIL counts and exits nonzero on failure. Not a measurement or device claim. |
| `docs/desync2/PR-7-MEASUREMENTS.md` | This design, usage, scenario matrix, budgets, device checklists and M4 cross-QEMU runbook. |

`selftest.sh` is validated on synthetic fixtures only (at this commit 204/204 checks pass under
dash, BusyBox sh 1.37 in Alpine and macOS `/bin/sh`); that validates the harness mechanics, not
target-device behavior, performance or PR-7 acceptance.

### 1.1 Relationship to PR-0 `bench/desync_resources.sh`

PR-0 is a separate history line (`desync2/pr-0-baseline` at `743eff3`), so
`src/tunvless/tests/bench/desync_resources.sh` is **not present in this branch** and is not
copied, vendored or modified here.  Instead:

- `run_scenario.sh` accepts an external executable path in `PR0_DESYNC_RESOURCES` and, when set,
  runs it as `"$PR0_DESYNC_RESOURCES" <label> <command...>` (the PR-0 usage) capturing PR-0
  stdout to `pr0-resources.txt` and stderr to `pr0-resources.stderr`.  When
  `PR0_DESYNC_RESOURCES` is unset/empty it runs the workload directly with `command.log`.
- `manifest.sh` always records `PR0_DESYNC_RESOURCES` and `PR0_DESYNC_RESOURCES_SHA256`
  (`unset`, `missing`, `sha256:<hex>` or `cksum:<crc>_<bytes>` fallback) for the exact external
  file that was executed.  For reference at the time of writing, the PR-0 file on
  `desync2/pr-0-baseline@743eff3` is 204 lines with
  SHA-256 `fd33a5db358cfff3517cfac6a868e2d69c9dd78f92cab84e3bb4e94bf845bf3e`; always trust the
  manifest-recorded hash of the file actually passed on the run (e.g. in a combined tree).
- The PR-0 script itself sums matching processes and box CPU over a single run using `/proc`
  and BusyBox sh/awk, with env `PROCESS_PIDS`, `DESYNC_CMD_ARG`, `PROCESS_NAME`,
  `SAMPLE_INTERVAL`, `SAMPLES_FILE`; its header notes that matching processes are expected to
  stay alive for the whole run, so restarts/exits are not tracked per lifetime.
- `sampler.sh` complements PR-0 with per-PID/per-thread TSV rows and per-lifetime
  (`PID+starttime`) CPU accounting across exits/restarts.  `run_scenario.sh` always runs the
  sampler, and can run the external PR-0 script in the same artifact directory at the same
  time.  PR-0's stdout may interleave wrapped-command stdout (PR-0 does not separate command
  stdio); direct mode has no such interleaving.

The router-side harness samples and orchestrates only.  **Load generation runs externally**
(another host driving iperf3/peer/flow scripts through the router), unless the operator
deliberately wraps a router-hosted client tool, in which case box CPU includes that driver.
`COUNTERS_CMD` is a short counter/snapshot hook, not a load driver.

## 2. Harness usage reference

Common requirements: Linux `/proc` (`PROC_ROOT` defaults to `/proc`), POSIX sh and POSIX/BusyBox
awk, plus standard BusyBox applets (`tr`, `grep`, `mktemp`, `date`, `sleep`, `mkdir`, `cmp` is not
needed).  `sha256sum` (or BusyBox `sha256sum`, macOS `shasum`, or POSIX `cksum` fallback) is used
for hashes.  No root is required; no python is used on the device.  Temporary state lives under
`${TMPDIR:-/tmp}` via `mktemp -d` and is removed by traps.

### 2.1 `sampler.sh`

```sh
sampler.sh
```

Samples until `SIGINT`/`SIGTERM`, or until `MAX_SAMPLES`/`DURATION` is reached.  Prints the
key=value summary on stdout and, when `SUMMARY_FILE` is set, writes the same lines there.

Selector:

- Default `tunvless:--desync,fircd:` selects `tunvless` children whose argv contains the exact
  flag `--desync` (e.g. Desync children launched by fircd; ordinary VLESS children and
  `--desync2-*` flags do not match) plus `fircd`.
- `SAMPLER_SELECTOR="comm[:exact_argflag],..."` overrides; non-empty `SAMPLER_SELECTOR` beats
  non-empty `PROCESS_SELECTORS`, which beats the default.  Each comma-separated entry is an
  exact comm match; a non-empty `:flag` suffix additionally requires that exact argv element.
  `fircd:` has an empty flag and matches comm only.  Example:
  `SAMPLER_SELECTOR="tunvless:--desync,fircd:"`.
- comm is parsed from `/proc/PID/stat` with `${line#* (}` / `${tmp%) *}` and the remainder with
  `${line##*) }`, so comm values with spaces/parens do not shift fields; argv matching reads
  `/proc/PID/cmdline` NUL-separated and compares lines exactly.

| Env | Default | Meaning |
| --- | --- | --- |
| `PROC_ROOT` | `/proc` | Proc filesystem root (override only for synthetic selftest fixtures). |
| `SAMPLE_INTERVAL` | `1` | Positive integer seconds between samples. |
| `SAMPLES_FILE` | unset | Raw per-sample TSV path (truncated at start). |
| `PER_PID_FILE` | unset | Raw per-process/per-thread TSV path (truncated at start). |
| `SUMMARY_FILE` | unset | Summary key=value file (same text as stdout). |
| `MAX_SAMPLES` | unbounded | Optional positive integer sample bound. |
| `DURATION` | unbounded | Optional positive integer bound on elapsed seconds. |
| `SAMPLER_CLK_TCK` | `getconf CLK_TCK` else `100` | USER_HZ override (normally only for tests). |
| `SAMPLER_SELECTOR` / `PROCESS_SELECTORS` | unset | Selector override / alias (see above). |
| `TMPDIR` | `/tmp` | Parent for the mktemp state directory (removed on exit). |

`SAMPLES_FILE` columns (tab-separated, no header row, one row per sample):

| Col | Name | Meaning |
| --- | --- | --- |
| 1 | `sample` | 1-based sample index. |
| 2 | `uptime` | Seconds from `$PROC_ROOT/uptime` first field (`date +%s` fallback; see `uptime_source`). |
| 3 | `box_available` | `1` if the `cpu ` line of `$PROC_ROOT/stat` was readable, else `0`. |
| 4 | `box_total` | Box jiffies total (sum of first 8 cpu values; `0` when unavailable). |
| 5 | `box_idle` | Box idle+iowait jiffies (`0` when unavailable). |
| 6 | `nproc` | Live matching processes in this sample. |
| 7 | `rss_sum_kb` | Sum of `VmRSS` over live matching processes (kB). |
| 8 | `hwm_sum_kb` | Sum of `VmHWM` over live matching processes (kB). |
| 9 | `threads_sum` | Sum of thread counts over live matching processes. |
| 10 | `fds_sum` | Sum of open fd counts over live matching processes. |
| 11 | `rss_max_kb` | Max single-process `VmRSS` in this sample (kB). |
| 12 | `hwm_max_kb` | Max single-process `VmHWM` in this sample (kB). |
| 13 | `threads_max` | Max single-process thread count in this sample. |
| 14 | `fds_max` | Max single-process fd count in this sample. |
| 15 | `ticks_sum` | Instantaneous sum of `utime+stime` over live matching processes (jiffies). |
| 16 | `lifetime_delta_ticks` | Sum of per-lifetime tick deltas in this sample (first observation = baseline delta 0). |

`PER_PID_FILE` columns (tab-separated, no header row, same sample index as `SAMPLES_FILE`):

| Col | Name | Meaning |
| --- | --- | --- |
| 1 | `sample` | Sample index. |
| 2 | `uptime` | Sample uptime. |
| 3 | `kind` | `proc` or `thread`. |
| 4 | `pid` | Process PID. |
| 5 | `tid` | `0` for `proc` rows; task TID for `thread` rows. |
| 6 | `starttime` | stat field 22 (`PID` starttime, or task starttime for thread rows). |
| 7 | `comm` | stat comm of the process/thread. |
| 8 | `state` | stat state field (field 3). |
| 9 | `rss_kb` | Process `VmRSS` (`0` on thread rows to avoid double counting). |
| 10 | `hwm_kb` | Process `VmHWM` (`0` on thread rows). |
| 11 | `threads` | Process `Threads` (`0` on thread rows). |
| 12 | `fds` | Process fd count (`0` on thread rows). |
| 13 | `ticks` | Process `utime+stime`, or thread `utime+stime` from `task/TID/stat`. |
| 14 | `delta_ticks` | Tick delta from the previous sample of the same lifetime key. |

Accounting and edge behavior:

- CPU ticks are summed per process lifetime keyed by `PID+starttime`.  The first observation of
  a lifetime establishes the baseline (delta 0); later samples add
  `ticks - last_ticks_of_that_lifetime`.  An exited process keeps its accumulated ticks in the
  total (it is not subtracted).  A reused PID with a new starttime is a new lifetime, so restart
  cannot create a bogus wrap/merge delta.  Thread deltas are diagnostic and keyed by
  `pid+tid+task_starttime`; they are not added to the process total.
- Summary peaks (`peak_rss_sum_kb`, `peak_hwm_sum_kb`, `peak_rss_process_kb`,
  `peak_hwm_process_kb`, `max_processes`, `threads_max_sum`, `threads_max_process`,
  `fds_max_sum`, `fds_max_process`) are maxima of per-sample values; `seen_process` is 1 if any
  matching process appeared.  `process_cpu_ticks` is the sum of all lifetime deltas;
  `process_cpu_s = ticks / hz` and `process_cpu_pct_one_core = ticks*100/(elapsed_s*hz)`.
- Box CPU uses first/last sample `/proc/stat` deltas.  When `$PROC_ROOT/stat` is unavailable,
  `box_cpu_available=0`, `box_cpus=NA`, `box_cpu_pct_one_core=NA`,
  `box_cpu_pct_all_cores=NA`.  Percentages use 100 = one hardware thread.  Box CPU includes the
  sampler and any wrapped workload; drive load from another host.
- `/proc/PID/status` supplies `VmRSS`, `VmHWM`, `Threads`; missing `Threads` falls back to
  counting `task/[0-9]*` directories.  FDs are counted as entries in `fd/`; an unreadable or
  missing fd directory counts 0 without error.  Unreadable/malformed entries are ignored; a
  matching process whose status cannot be read is skipped for that sample.
- Traps: `SIGINT`/`SIGTERM` stop cleanly after the current step, still emit the summary and exit
  0 with `stop_reason=signal`.  `MAX_SAMPLES`/`DURATION` exit 0 with
  `stop_reason=max_samples|duration`.  Usage/config errors exit 2 before sampling.  A mid-run
  samples/state write failure stops with `stop_reason=io_error` and summary `exit=1`.
- Summary keys in order: `selector`, `proc_root`, `sample_interval_s`, `clk_tck`,
  `uptime_source` (`proc`|`date`), `stop_reason`, `samples`, `elapsed_s`, `seen_process`,
  `max_processes`, `peak_rss_sum_kb`, `peak_hwm_sum_kb`, `peak_rss_process_kb`,
  `peak_hwm_process_kb`, `threads_max_sum`, `threads_max_process`, `fds_max_sum`,
  `fds_max_process`, `process_cpu_ticks`, `process_cpu_s`, `process_cpu_pct_one_core`,
  `box_cpu_available`, `box_cpus`, `box_cpu_pct_one_core`, `box_cpu_pct_all_cores`, `exit`.

### 2.2 `manifest.sh`

```sh
manifest.sh <outdir> [binary paths...]
```

Creates `<outdir>` if needed and writes `<outdir>/manifest.txt`.  Missing binaries, scripts,
configs or `/proc` files are recorded as `missing`/`unavailable`; the manifest still succeeds
(exit 0).  Usage/config errors exit 2; failure to write `manifest.txt` exits 1.  Binary arguments
containing `/` are recorded as given (relative paths made absolute); bare names are looked up via
`command -v` (PATH).  `CONFIG_PATHS` is a whitespace-separated list (paths with whitespace are
not supported in that list).

| Env | Manifest keys / use |
| --- | --- |
| `PR0_DESYNC_RESOURCES` | `PR0_DESYNC_RESOURCES=<path|unset>` and `PR0_DESYNC_RESOURCES_SHA256=<sha256:...|cksum:...|missing|unset>` for the external script; hashed only, never copied or modified. |
| `CONFIG_PATHS` | `CONFIG_PATHS=<list|unset>` and one `config=<path> hash=<sha256:...|cksum:...|missing>` per entry. |
| `SAMPLER_SELECTOR` / `PROCESS_SELECTORS` | `SAMPLER_SELECTOR=<effective>` and `SAMPLER_SELECTOR_SOURCE=SAMPLER_SELECTOR|PROCESS_SELECTORS|default`, resolved identically to `sampler.sh` (non-empty selector wins; default `tunvless:--desync,fircd:`). |
| `SAMPLE_INTERVAL` | `SAMPLE_INTERVAL=<value|1>`, `sample_interval_source=env|default`. |
| `DEVICE_LABEL` | When non-empty: `DEVICE_LABEL=<label>`, `target_device_acceptance=not_inferred`, note that label is recorded only.  When unset/empty: `DEVICE_LABEL=unset`, `target_device_acceptance=false`, note that host/selftest/QEMU artifacts are not device acceptance.  Acceptance is never inferred or set true. |
| `PROC_ROOT` | Optional `/proc` override (default `/proc`) for `meminfo`/`cpuinfo`; missing files are recorded `unavailable`. |

`manifest.txt` keys: `manifest_version`, `date_utc` (`YYYY-MM-DDTHH:MM:SSZ`), `hostname`,
`uname_a`, `uname_m`, `arch`, `endianness` (derived from `uname -m`: `mips`/`mips64` = big,
`mipsel`/`mips64el` = little, `aarch64`/`arm64`/`armv*`/`x86_64`/`i?86` = little, else
`unknown`), `kernel`, `git` (`git rev-parse HEAD` if available else `unavailable`), `proc_root`,
`mem_total_kb` (from `MemTotal:` in `meminfo`), repeated `cpuinfo=<line>` (unique model/key
lines such as `model name`, `Model`, `Hardware`, `system type`, `machine`, `cpu model`,
`Features`, `isa`, `CPU implementer/part/architecture/variant/revision`, `BogoMIPS`,
`Revision`; otherwise `cpuinfo=unavailable`), `hash_tool`, `script_dir`, repeated
`script=<name> hash=<...>` for `sampler.sh`, `manifest.sh`, `run_scenario.sh`, `selftest.sh`,
the PR-0 lines, `SAMPLER_SELECTOR*`, `SAMPLE_INTERVAL*`, `CONFIG_PATHS`/`config=`,
`binaries=none` or repeated `binary=<arg> path=<resolved> hash=<...|missing>`, and the
`DEVICE_LABEL`/`target_device_acceptance*` lines.  Hash format is `sha256:<hex>` from
`sha256sum`, BusyBox `sha256sum` or `shasum`, else `cksum:<crc>_<bytes>`, `<hash_tool>` records
which tool was used, and unreadable files are `unavailable` (or `missing` for a named path).

### 2.3 `run_scenario.sh`

```sh
run_scenario.sh <label> -- <command...>
```

Creates `ARTIFACT_ROOT/<UTC timestamp>-<sanitized-label>/` (unique `-N` suffix on collision;
label characters outside `[A-Za-z0-9._-]` become `_`), prints exactly one
`artifact_dir=<path>` line to stdout, then:

1. writes `scenario.txt` and calls `manifest.sh` (passing `MANIFEST_BINARIES` as
   whitespace-separated binary paths);
2. runs optional `COUNTERS_CMD` via `sh -c` before the workload (outside the sampler window)
   capturing stdout+stderr to `counters-before.txt` and exit status to `counters-before.exit`
   (`exit=<rc>`);
3. starts `sampler.sh` in the background with `SAMPLES_FILE`, `PER_PID_FILE`, `SUMMARY_FILE`
   set into the artifact dir, `MAX_SAMPLES`/`DURATION` cleared, and waits up to 5 seconds for
   the first sample row (if the sampler dies or never produces a first sample, the command is
   not started and the runner exits 125);
4. runs the workload in the background and waits for it:
   - direct mode (`PR0_DESYNC_RESOURCES` unset/empty): `<command...>` with stdout+stderr to
     `command.log`;
   - PR-0 mode (`PR0_DESYNC_RESOURCES` is an executable file): the external PR-0 script as
     `"$PR0_DESYNC_RESOURCES" <label> <command...>` with stdout to `pr0-resources.txt` and
     stderr to `pr0-resources.stderr` (no `command.log` in this mode);
5. stops the sampler with `SIGTERM` and waits for it (`sampler.exit` records its status);
6. on normal completion runs `COUNTERS_CMD` again into `counters-after.txt` /
   `counters-after.exit` (after the sampler stopped), writes `exit.txt`, prints nothing more to
   stdout and exits with the workload's exit code.

| Env | Meaning |
| --- | --- |
| `ARTIFACT_ROOT` | Artifact root directory; default `./desync2-artifacts` (created if needed). |
| `PR0_DESYNC_RESOURCES` | Optional external executable PR-0 `desync_resources.sh` path.  If non-empty and not an executable file, the runner exits 2 before creating artifacts. |
| `COUNTERS_CMD` | Optional short hook command run via `sh -c` before and after the workload.  Use it for policy/registry/ledger/API counter snapshots supplied by the operator (no web call is baked into the harness); it is not a load driver and its CPU is outside the sampler window.  Hook output goes to `counters-*.txt`, exit status to `counters-*.exit` (`exit=<rc>`); a hook failure is recorded and does not change the scenario exit code. |
| `MANIFEST_BINARIES` | Optional whitespace-separated binary paths forwarded to `manifest.sh` (no whitespace in paths). |
| `SAMPLE_INTERVAL` | Positive integer (default 1), validated by the runner and passed to the sampler. |
| `SAMPLER_SELECTOR`, `PROCESS_SELECTORS`, `PROC_ROOT`, `CONFIG_PATHS`, `DEVICE_LABEL`, `TMPDIR`, `SAMPLER_CLK_TCK` | Inherited and honored/recorded by `sampler.sh`/`manifest.sh` as documented above. |

`exit.txt` keys: `label`, `mode` (`direct`|`pr0-resources`), `command_exit` (direct command or
PR-0 script exit, or `unset` if never started), `pr0_resources_exit` (same value in PR-0 mode,
else `unset`), `sampler_exit` (or `unset`), `signal` (`none`|`INT`|`TERM`), `interrupted`
(`0`|`1`), `exit` (the runner's final exit code).  `scenario.txt` records label, mode, joined
command line, interval, artifact dir, start timestamp, PR-0 path (`unset` if direct) and
`counters_cmd` (`unset` if none).

Exit codes: the wrapped workload's exit code (direct command, or PR-0 script which returns the
command's exit code) on normal completion; `2` for usage/config errors before artifacts/command
(bad args, invalid `SAMPLE_INTERVAL`, missing harness scripts, non-executable
`PR0_DESYNC_RESOURCES`, cannot create `ARTIFACT_ROOT`/artifact dir); `125` for harness failure
after the artifact dir exists (`manifest.sh` failed, or sampler died/produced no first sample
before the workload started); `130`/`143` when `run_scenario.sh` itself receives `SIGINT`/
`SIGTERM` (children receive `SIGTERM`, are waited for, sampler is stopped, counters-after is
skipped, `exit.txt` still written).  A sampler failure after the workload started is recorded
in `sampler_exit`/`exit.txt` but does not replace the command exit code.

### 2.4 Artifact directory contents

| File | When | Contents |
| --- | --- | --- |
| `manifest.txt` | always | Provenance key=value manifest from `manifest.sh`. |
| `scenario.txt` | always | Label, mode, command, interval, artifact dir, start UTC, PR-0/counters hook settings. |
| `samples.tsv` | always (sampler) | Raw per-sample TSV (16 columns, schema in §2.1). |
| `per-pid.tsv` | always (sampler) | Raw per-process/per-thread TSV (14 columns, schema in §2.1). |
| `summary.txt` | always (successful sampler stop) | Key=value summary from `sampler.sh` (same text as `sampler.log` stdout). |
| `sampler.log` | always | Sampler stdout/stderr captured by `run_scenario.sh`. |
| `sampler.exit` | always (sampler stopped by runner) | `exit=<sampler status>` (normally 0). |
| `command.log` | direct mode | Wrapped command stdout+stderr. |
| `pr0-resources.txt` | PR-0 mode | External PR-0 script stdout (key=value summary, possibly interleaved with wrapped command stdout). |
| `pr0-resources.stderr` | PR-0 mode | External PR-0 script stderr. |
| `counters-before.txt` / `counters-after.txt` | `COUNTERS_CMD` non-empty | Hook stdout+stderr captured before/after the workload. |
| `counters-before.exit` / `counters-after.exit` | `COUNTERS_CMD` non-empty | `exit=<hook exit code>`. |
| `exit.txt` | always after harness setup | Final runner/workload/sampler status keys described above. |

### 2.5 `selftest.sh`

```sh
sh selftest.sh
SELFTEST_SHELL=dash dash selftest.sh      # exercise dash on the host
```

Creates private synthetic fake proc trees (stat/uptime/PID comm, cmdline, stat, status, fd/,
task/, malformed/unreadable entries), fake `/proc/cpuinfo`/`meminfo`, a temporary PR-0 stub
executable (not a repo copy) and a temporary fake binary, then checks: selection (tunvless with
exact `--desync`, tunvless with only `--desync2-*` excluded, `fircd`, non-matching comm),
spaces/parens in comm and custom selector, CPU deltas across samples, PID exit + PID restart
with new starttime, RSS/HWM sums and single-process maxima, threads/fds counts and missing fd
directory handling, malformed/unreadable paths, `MAX_SAMPLES`/`DURATION`/SIGTERM stop, missing
`/proc/stat` -> NA box CPU, temp cleanup, manifest fields/hashes/labels/missing entries, direct
and PR-0-stub run_scenario runs, `COUNTERS_CMD` before/after hook, usage errors and sampler
start failure (125).  It prints TAP-style lines and `selftest: PASS=<n> FAIL=<m>`, exiting
nonzero on failure.  `SELFTEST_SHELL` (default `sh`) selects the shell used to launch the
scripts.  It uses synthetic data only and never proves device performance or acceptance.

## 3. Gate map (M1-M5) and budget reference

Status vocabulary used in this runbook: **UNRUN** = not executed/not claimed in this change;
**PENDING** = requires a different environment or later PR gate; never treat synthetic
selftest, host runs or QEMU/TCG runs as target-device acceptance.

| Gate (map §3.10) | What proves it | Available mechanism | Status in this change |
| --- | --- | --- | --- |
| M1 Structural memory limits | Allocator counters/fault injection, deny-at-boundaries, codec/registry/policy/stack/cross-QEMU builds (`-Wvla -Wframe-larger-than=2048`, no alloca, static/session size checks, 32-bit/big-endian MIPS + ARM64, D1 `double` bitwise equivalence) show caps hold and startup decode stays within input ≤16 KiB/staging ≤4 MiB/new ≤~4.1 MiB/full ≤~4.6 MiB. | Production/unit/CI structural tests (PR-6/7 executor + CI scope); benchmark scripts only observe device RSS/HWM side. | **UNRUN** here (not part of this harness); M1 is not proven by device sampling or QEMU-user/TCG runs. |
| M2 NC-1812 ARM64 / Cortex-A73 device | Idle/ready, first connection, collection/plan, steady relay x1/x4, many idle TCP, pool-saturated, 2+ mixed D1/D2, raw where supported; RSS/HWM/CPU/fds/threads per-process and summed `tunvless`+`fircd` vs direct/D1 baseline; separate policy/saver/learner/registry/ledger/raw-lease/parent-cache counters. | `run_scenario.sh` + `sampler.sh` + `manifest.sh` (+ external PR-0 script) on a real NC-1812 or equivalent 5.4-class ARM64 device. | **UNRUN** — no physical device used; checklist in §5. |
| M3 MIPS/MIPSEL 3.4 device + structural | Cross builds/QEMU-user pure tests (strict `-Werror`, codec/registry/policy/raw golden differentials, 32-bit overflow/stack checks) plus real-device RSS/HWM/CPU for idle/ready/relay/mixed/D2 flow-only/policy startup peak; MIPS 3.4 raw refusal explicit/no socket-only fallback, flow-only works. | Cross tests/CI (executor scope) + same harness on a real MIPS/MIPSEL 3.4 router. | **UNRUN** — no MIPS device or cross run performed here; checklist in §5. |
| M4 Cross-QEMU end-to-end functional | Provisioned QEMU-system aarch64/mipsel/mips guests (5.4+ kernel/rootfs/TUN/netns where available) run flow/raw netns scripts; flow-only D2, raw where caps, D1 coexistence, policy Auto functional, startup/decode/limits, manual D2; skip vs failure distinguished; MIPS 3.4 raw absent with reason. | Existing `src/tunvless/tests/desync2/run-netns.sh` / `run-raw-netns.sh` in QEMU-system guests; functional only. | **UNRUN** — no QEMU-system guest run; instructions in §6.  QEMU/TCG is never performance or device-acceptance proof. |
| M5 Memory/RSS return & leak | After stress/start-stop/clear/probe/restart: policy/saver/learner/temp/fd/thread counts return to working set; no temp files, dangling snapshots, hidden per-flow growth; slow saver event loop responsive; D1/neighbor unaffected. | Repeated `run_scenario.sh` idle/stress/idle cycles + sampler per-pid/per-thread TSV + counters; plus stress/fault/ASan/LSan/TSan suites (executor/CI). | **UNRUN** on devices; stress/sanitizer suites not run by this harness change. |

Budget/counter reference (values are the map's structural budgets, not measurements):

| Budget item | Structural cap/budget (map §2/§3.10) | Structural/unit source | Device observation via harness |
| --- | --- | --- | --- |
| Policy live pool | ≤4 MiB (`POLICY_LIVE_CAP`); D1-only max ~3 MiB fits; evict/error rather than exceed | Policy core allocator/accounting tests | Policy live pool accounted counter via `COUNTERS_CMD`; summarized in scenario table; process RSS/HWM. |
| Saver snapshot/retained versions | ≤1 MiB (`POLICY_SNAPSHOT_CAP`); policy+saver ≤5 MiB; single saver thread auto only, stack ≤64 KiB (attr 60 KiB), 16 KiB buffer, retained cap cancels/retries | Saver fault/COW tests | Saver snapshot/retained counter (if exposed by operator hook) + policy+saver totals vs caps; threads/fds in sampler. |
| Learner | ≤512 KiB incl. 2×128 KiB stacks + state/scratch; lazy workers only when needed; D2 probe scratch ≤64 KiB per active probe × ≤2 active probes (≤128 KiB) | Learner provider/budget tests | Learner accounted counter; thread count (`threads_max_sum`/per-thread rows) shows workers; RSS/HWM. |
| Policy-side steady worst case | ≤~6.0 MiB = policy live 4 + saver 1 + registry D2 part 0.5 + learner 0.5 | Combined budget analysis/tests | Sum of accounted counters vs ~6.0 MiB; process RSS/HWM as secondary reality check. |
| Registry D2 part + supervisor ledger | Registry D2 accounted/reservation ≤0.5 MiB within supervisor reservation; registry accounted/reservation + supervisor ledger ≤4 MiB sum (B-4 ledger 4 MiB; no global thread/traffic lock) | `d2registry`/ledger/reservation tests | Supervisor ledger sum/reservations and registry accounted/reservation counters via hook; startup/refusal/last-good logs. |
| Raw leases / raw fds | Shared ledger 512 KiB + ≤8 raw leases + ≤8 raw fds (D2 engine pool 1 MiB/64 KiB flow/16 KiB plan/256 steps is separate engine pooling) | Raw/ledger unit tests | Raw lease bytes/count and raw fd counter via hook or logs; sampler fds; raw active only where caps supported. |
| Parent snapshot cache / single-flight temp | ≤2 generations / ≤4 MiB serialized total shared handle; single-flight decode transient transport buffer ≤2 MiB+1 outside reservation; no hidden copies | PR-4/5 snapshot/admission tests | Parent snapshot cache bytes and single-flight temporary budget counters/logs via hook; RSS/HWM. |
| Startup `.policy` decode | Input buffer ≤16 KiB, staging ≤4 MiB, startup new allocations ≤~4.1 MiB, full resident incl. registry ≤~4.6 MiB, old metadata ≤64 KiB; future non-MVP full reload ≤8.1/8.6 MiB measured only/out of MVP | Allocator peak/fake-FS decode tests + cross-QEMU structural | Startup allocator tests are M1; device sampler captures peak `VmHWM`/RSS after fresh start (`idle-after-ready`) alongside counters. |
| Per-flow memory | `struct pol_stream` ~0.3 KiB + order/bitsets sized by actual registry count from policy pool; no fixed 46-candidate truncation; no per-candidate/ID/IR deep copy; no VLA/alloca/large stack | Structural/compile/size tests | Many-idle-TCP/pool-saturated/steady scenarios RSS/HWM growth vs baseline; ledger/fd counters. |
| Process resources (summed) | No numeric threshold before baseline: per-process and summed `tunvless` (`--desync`) + `fircd` RSS/HWM/CPU/fds/threads vs direct tunnel/D1 legacy baseline; no unexplained growth/leak; D1/neighbor unaffected | Baseline-first policy (see §7) | `sampler.sh` summary + `per-pid.tsv`; PR-0 script summary when provided; box CPU context. |
| MIPS/MIPSEL 3.4 | Same budgets on device; raw unavailable locally without caps/NO_WP → explicit refusal, no socket-only fallback; flow-only D2 works | Cross builds/QEMU-user tests + real device | Harness runs same scenarios; raw-refusal recorded explicitly; flow-only RSS/HWM/CPU captured. |

**PR-7 probe accounting clarification (measured aarch64 sizes; not a device measurement):**
the learner side adds no per-probe heap scratch beyond the existing shared 4,096-byte TLS
ClientHello buffer per learner worker (reused for the D2 control hello; no PSK/early data) plus
small stack state; the 2×128 KiB worker stacks + `dsyl_state` + queue/items remain within the
512 KiB learner budget.  The D2 active probe executes inside the existing runtime 1 MiB D2
engine pool under `rt->d2_mu`: on aarch64 the pool blocks for one active probe are the existing
64 KiB first-flight data block (`65,536 + 48 B` pool header = 65,584 B), flow plan block
(`4,120 + 48` = 4,168 B) and attempt (`2,264 + 48` = 2,312 B) = **72,064 B** for flow-only, or
raw plan (`5,168 + 48` = 5,216 B) instead of flow plan = **73,112 B** for raw; ≤2 concurrent
probes peak at ≈144–146 KiB inside the 1 MiB pool and are released on every outcome.  Thus the
inclusive engine-pool scratch per active probe is ~6.5–7.6 KiB above 64 KiB if the existing
data block is counted; the 64 KiB-budget claim applies only to probe-specific learner scratch
outside the already-budgeted 1 MiB engine pool.  Do not claim inclusive engine-probe scratch
≤64 KiB without coordinated engine-pool changes; this document records the exact breakdown.

## 4. Scenario matrix (M1-M5, router-side wrapper + external hooks)

All runs below are on the **router** side; load generators/drivers run externally (another host
through the router), unless explicitly noted.  `COUNTERS_CMD` snapshots counters/API state before
and after the workload; it is not a load driver.  For each scenario capture the `ARTIFACT_ROOT`
directory and note driver parameters/fixture hashes/seeds in the evidence record.

| Scenario | Map gate | Router-side wrapper command | External driver / hook | Expected counters / budgets to check | Status (NC-1812 ARM64, MIPS 3.4) |
| --- | --- | --- | --- | --- | --- |
| Structural limits | M1 | (not a `run_scenario` workload) | Allocator peak/deny-at-boundary, fake-FS decode, stack/VLA/alloca compile checks, cross-QEMU unit/codec/policy tests (`-Werror`, 32-bit overflow, BE/LE golden) | Policy ≤4 MiB, saver ≤1 MiB, learner ≤512 KiB incl. 2×128 KiB stacks + D2 scratch ≤64 KiB×2, registry+ledger ≤4 MiB, raw 512 KiB/8/8, startup input ≤16 KiB/new ≤~4.1 MiB/full ≤~4.6 MiB, policy-side ≤~6.0 MiB | **UNRUN** (outside bench harness; pending PR-7/CI) |
| Idle after ready | M2, M3, M5 baseline | `run_scenario.sh idle-after-ready -- sleep 120` | No traffic; operator/API counter hook snapshots policy live, saver snapshot/retained, learner, registry accounted/reservation, supervisor ledger sum/reservations, parent cache/single-flight, raw leases (0), API rows.  Repeat for legacy D1 (`FIRC_DESYNC_POLICY` unset) and policy Auto (`FIRC_DESYNC_POLICY=1`) with identical config. | `peak_rss_sum_kb`/`peak_hwm_sum_kb`/threads/fds at steady idle; policy live ≤4 MiB; saver ≤1 MiB; learner ≤512 KiB (expect only needed workers; D1-only legacy no extra learner threads); registry+ledger ≤4 MiB sum; no growth across samples; HWM captures startup decode peak after fresh start. | **UNRUN** |
| First connection | M2, M3 | `run_scenario.sh first-connection -- sleep 30` | External client opens one new TCP flow through the tunnel right after ready (fixed peer/TLS fixture and seed; record driver command).  `COUNTERS_CMD` before/after snapshots. | Flow arrives/decides without duplicate payload; policy/saver/learner counters within budgets; RSS/HWM/threads/fds vs idle baseline; no unexpected fd/thread spike; learner worker count only if a suitable candidate triggers it (PR-7 lazy semantics). | **UNRUN** |
| Collection/plan | M2, M3, M4 functional seam | `run_scenario.sh collection-plan -- sleep 30` | External client flow that exercises the D2 collection/plan path (policy Auto with fixed D2 snapshot fixture; record fixture hash/seed and mode).  `COUNTERS_CMD` snapshots pool/ledger/registry counters. | D2 engine pool 1 MiB, 64 KiB flow/16 KiB plan, raw leases only if raw candidate selected; collector/plan memory bounded; policy live pool/saver/learner unchanged beyond budgets; `per-pid.tsv` per-thread rows show no extra workers/scheduler. | **UNRUN** |
| Steady relay x1 | M2, M3 | `run_scenario.sh steady-1 -- sleep 60` (router-side sampler; load external) | External host drives one stream through the router for ~60 s (e.g. `iperf3 -c <router-or-server> -t 55 -P 1` from the external client; record exact command).  If the router itself runs the client tool instead, use it as the wrapped command and note box CPU includes it. | Summarized RSS/HWM/CPU/fds/threads per-process + summed `tunvless`+`fircd` vs direct/D1 baseline; thread count stable (no per-flow threads); policy live ≤4 MiB, saver ≤1 MiB, learner ≤512 KiB; registry+ledger ≤4 MiB sum; parent cache/temp single-flight within cap; event-loop responsiveness (functional checks). | **UNRUN** |
| Steady relay x4 | M2, M3 | `run_scenario.sh steady-4 -- sleep 60` | External host drives four parallel streams for ~60 s (e.g. `iperf3 -P 4`; record exact command). | Same budgets as steady x1; RSS/HWM vs x1 should not grow per flow beyond ledger/pool caps; `process_cpu_pct_one_core`/box CPU recorded; threads/fds flat; raw lease/fd caps if raw active. | **UNRUN** |
| Many idle TCP | M2, M3 | `run_scenario.sh many-idle-tcp -- sleep 60` | External driver opens a fixed N idle TCP connections through the tunnel and holds them for the window (record N/seed/driver; use the same N for baseline and policy). | Per-flow order/bitsets from policy pool (no fixed deep copies); fd/ledger/policy counters bounded; RSS/HWM growth vs direct/D1 baseline; no hidden per-flow thread; fds_max_sum/threads_max_sum stable. | **UNRUN** |
| Pool-saturated | M2, M3 | `run_scenario.sh pool-saturated -- sleep 60` | External fixed-seed workload creates many distinct host/key entries (e.g. per-host flows/requests) until policy live pool reaches cap and eviction/error paths run; record generator seed/parameters. | Policy live pool accounted ≤4 MiB at cap, explicit eviction/error not unbounded growth; RSS/HWM plateaus; saver snapshot ≤1 MiB; learner ≤512 KiB; registry+ledger ≤4 MiB sum; no temp/file growth. | **UNRUN** |
| 2+ concurrent mixed D1/D2 tunnels | M2, M3, M5 | `run_scenario.sh mixed-d1-d2 -- sleep 60` | Configure at least two tunnel instances with mixed D1 and D2 execution (plus `fircd`), drive both externally with fixed fixtures/seeds; record config paths/hashes.  Use `PER_PID_FILE` and `SAMPLER_SELECTOR` to separate PIDs; default selector sums all `tunvless --desync` + `fircd`. | Summed and per-process RSS/HWM/CPU/fds/threads vs direct/D1 baseline; supervisor ledger sum/reservations ≤4 MiB; policy pools per process within 4/1/0.5 MiB; registry accounted/reservation; raw leases shared ledger; D1/neighbor tunnel unaffected. | **UNRUN** |
| Raw active (where caps supported) | M2, M3 | `run_scenario.sh raw-active -- sleep 60` | Only where runtime raw caps permit (e.g. ARM64/5.4-class with caps): external peer drives raw-strategy D2 flows with fixed fixture/seed (e.g. `d2_raw_exec.snap` / `d2_raw.snap` recorded).  On MIPS 3.4/no-NO_WP: run flow-only scenario and capture explicit raw refusal (`raw unavailable`, no socket-only fallback, no raw socket/lease created). | Raw lease ledger ≤512 KiB / ≤8 leases / ≤8 raw fds; D2 engine pool 1 MiB bounded; raw fd counts via sampler + hook; RSS/HWM/CPU vs flow-only/D1 baseline; MIPS 3.4 refusal logged with reason. | **UNRUN** |
| Startup/decode peak | M1, M2, M3 | `run_scenario.sh startup-idle -- sleep 60` started immediately as tunnel starts (or `idle-after-ready` on fresh start) | No traffic; capture `/state`/policy counters before/after; pair with M1 allocator tests (input buffer ≤16 KiB, staging ≤4 MiB, new ≤~4.1 MiB, full resident ≤~4.6 MiB). | `peak_hwm_sum_kb`/`peak_hwm_process_kb` after fresh start vs budget; old metadata ≤64 KiB; saver initial save before ready; registry D2 ≤0.5 MiB; no temp leftovers; non-MVP reload ≤8.1/8.6 MiB measured only if evaluated. | **UNRUN** |
| Return/leak after stress/clear/restart (M5) | M5 | Repeat `idle-after-ready` → stress driver → clear/start-stop/probe/restart cycles → `idle-after-ready` with sampler running throughout or per phase | External stress/probe/clear loop (fixed seed) + `COUNTERS_CMD` snapshots each phase; inspect `per-pid.tsv`, `summary.txt`, counters; check temp files under cache/tmp dirs. | Policy/saver/learner/registry/ledger/raw/temp/fd/thread counts return to working set; RSS returns to idle working set; no temp files/dangling snapshots/hidden growth; D1/neighbor unaffected; event loop responsive. | **UNRUN** |

Generic invocation template (router shell; paths are operator-supplied placeholders):

```sh
cd /path/to/artifacts-parent
SAMPLER_SELECTOR="tunvless:--desync,fircd:" SAMPLE_INTERVAL=1 \
PR0_DESYNC_RESOURCES=/path/to/external/desync_resources.sh \
COUNTERS_CMD='/path/to/operator/counters-snapshot.sh' \
MANIFEST_BINARIES="/path/to/fircd /path/to/tunvless" \
CONFIG_PATHS="/path/to/router-config /path/to/tun-policy-state" \
DEVICE_LABEL="NC-1812-<unit-or-operator-label>" \
sh /path/to/bench/desync2/run_scenario.sh idle-after-ready -- sleep 120
```

The workload command in `run_scenario.sh <label> -- <command...>` is the router-side wrapper
command (e.g. `sleep 60`/`sleep 120`, or an external/on-router traffic driver); first-connection,
collection/plan, pool saturation, many-idle-TCP and mixed-tunnel workloads are driven by an
external host client/peer script while the wrapper sleeps, with `COUNTERS_CMD` only taking short
before/after snapshots.  No HTTP/web calls are embedded in the harness; if the operator's
counters hook queries the router API, that command is supplied by the operator and its stdout is
captured in `counters-*.txt`.

## 5. Device checklists (NC-1812 ARM64 and MIPS/MIPSEL 3.4)

Both checklists are **UNRUN**.  Complete every metadata field before a run; never overwrite a
status with a guess or copy host/QEMU numbers.  Required device/kernel details and fixed
fixtures are identical for both targets unless noted.

### 5.0 NC-1812 /tmp-only quick start (one screen)

Goal: stage the aarch64 binary + harness in `/tmp` and collect artifacts for this document
without touching the router's production configuration or services.  **Hard rule:** never
overwrite installed binaries, edit production `fircd`/tunnels config, restart `fircd`, or
change production routing/iptables/control state.

1. On the build host, create bundle layout: `bin/tunvless` (built aarch64 binary, record
   hash), `bench/desync2/*.sh`, fixed fixtures `tests/fixtures/{d2_flow,d2_raw_exec,d2_raw}.snap`,
   `docs/desync2/PR-7-MEASUREMENTS.md`, and unmodified PR-0 `bench/desync_resources.sh`
   (`fd33a5db…`; needed only if step 3 sets `PR0_DESYNC_RESOURCES`):
   `tar -C bundle -czf pr7-bench-aarch64.tgz .`
   then `scp pr7-bench-aarch64.tgz <admin>@<NC-1812>:/tmp/`.
2. On NC-1812 unpack only under `/tmp` and verify (use `sha256sum`, BusyBox `sha256sum`, or
   `cksum` if absent):
   ```sh
   mkdir -p /tmp/pr7-bench && tar -xzf /tmp/pr7-bench-aarch64.tgz -C /tmp/pr7-bench
   cd /tmp/pr7-bench && sha256sum bin/tunvless bench/desync2/*.sh tests/fixtures/*.snap
   [ ! -e bench/desync_resources.sh ] || sha256sum bench/desync_resources.sh
   sh bench/desync2/selftest.sh && chmod +x bin/tunvless   # selftest expects 204/0, synthetic only
   ```
3. Safe live baseline capture — read-only `/proc` sampling of existing services; artifacts stay
   under `/tmp/pr7-bench/artifacts`; no config/service changes:
   ```sh
   cd /tmp/pr7-bench
   SAMPLER_SELECTOR="tunvless:--desync,fircd:" SAMPLE_INTERVAL=1 \
   MANIFEST_BINARIES="$(command -v fircd) $(command -v tunvless) /tmp/pr7-bench/bin/tunvless" \
   CONFIG_PATHS="<read-only production config path(s)>" DEVICE_LABEL="NC-1812-<unit>" \
   ARTIFACT_ROOT=/tmp/pr7-bench/artifacts PR0_DESYNC_RESOURCES=/tmp/pr7-bench/bench/desync_resources.sh \
   sh bench/desync2/run_scenario.sh idle-after-ready -- sleep 120
   ```
   If the PR-0 script is not staged, omit the `PR0_DESYNC_RESOURCES` assignment (a non-executable
   path makes `run_scenario.sh` exit 2).  Repeat with other §4 labels (`steady-1`/`steady-4`,
   `many-idle-tcp`, etc.) while an external host drives traffic; never edit router config or
   restart `fircd`.
4. Candidate-binary policy Auto measurements — **lab unit or approved maintenance window only,
   never production tunnels/config**: run `/tmp/pr7-bench/bin/tunvless` in an isolated temporary
   test instance (separate device/config/state/ports, e.g. disposable test `fircd` or test netns;
   point only that test instance at the staged binary with
   `FIRC_TUNVLESS_BIN=/tmp/pr7-bench/bin/tunvless`), keep `.policy`/`.desync` under
   `/tmp/pr7-bench/state`, and wrap the same `run_scenario.sh` commands.  If no isolated test
   instance is available, stop after step 3 and leave policy-Auto device rows **UNRUN**.
5. Retrieve and record: `scp -r <admin>@<NC-1812>:/tmp/pr7-bench/artifacts ./pr7-artifacts-NC1812-<date>`,
   archive with `tar` + `sha256sum`, check each `exit.txt`/`summary.txt`/`manifest.txt`, fill §5.2
   rows only from actual artifacts (leave `target_device_acceptance=false`; acceptance is a
   separate record), and never commit device artifacts to the repository.

### 5.0.1 Software gates completed before device runs (host only; not device measurements)

- **Combined PR-0 + final PR-7 oracle** built from the test sources/fixtures in a temporary
  `git merge-tree` tree (`743eff3` + `2694e0f` -> tree
  `00109ea332132fcc598082acbeb16f97973c55c6`; unmerged tree, conflicts resolved only in the
  temporary Makefile copy; no branch merge): `dsybaseline` **4/0**, `dsymemgolden` **38/0**,
  `dsyautoref` **1/0**; `--emit` outputs were byte-identical to the frozen fixtures, and fixture
  SHA-256 values were unchanged before/after (`desync1-baseline.txt` `9bbee573…fc2b`,
  `desync1-memory-v3.bin` `5a3aed79…7c99`, `desync1-auto-ref.txt` `12772ae1…be1b`).
- **TSan/stress (local Alpine aarch64, clang 20):** `dsyprobe_d2match` **237/0**,
  `dsypolicylearnmatch` **22/0**, `dsypolicyrtmatch` **182/0**, `dsypolicyiofaultmatch`
  **383/0** under ThreadSanitizer after fixing the unlocked `pol_generation` read, the saver
  clear-barrier redundant post-barrier save race, and a test atomic flag; 10× stress loops of
  probe/learner/rt passed and 20× qemu-aarch64 stress of `dsypolicyrtmatch` passed; ASan/LSan
  `dsyprobe_d2match` 237/0, `dsypolicylearnmatch` 22/0, `dsypolicyrtmatch` 182/0,
  `dsypolicyiofaultmatch` 383/0 with no leaks.  `dsyprobe_d2match` includes the IPv6 no-job
  test (IPv4-only MVP: pass-through IPv6 TCP with zero probe jobs/threads, intro ledger
  untouched, no D2 stats).
- **Cross-QEMU CI:** PR-6/PR-7 pure/policy suites (including `dsypolicyd2livematch`,
  `dsypolicyrtmatch`, `dsypolicymemmatch`, `dsypolicyiofaultmatch`, `dsymemimportmatch`,
  `dsypolicyiomatch`, `d2probematch`, `dsyprobe_d2match`, etc.) are in the `tunvless_cross`
  qemu test list for aarch64, mipsel and big-endian mips in `.github/workflows/check-c.yml`;
  CI results are tracked separately and are not device measurements.  The Ubuntu glibc cross
  toolchains for those three targets define `PTHREAD_STACK_MIN = 128 KiB`; the saver raises its
  requested stack attr to that libc floor there (musl/production keeps 60 KiB attr under the
  64 KiB cap), and `dsypolicyiofaultmatch` bounds the observed stack by that floor.

### 5.1 Common preflight (both devices)

- [ ] Device label recorded via `DEVICE_LABEL` (e.g. `NC-1812-<unit>` / `MIPS-<model>-<unit>`);
      manifest `target_device_acceptance` remains `false` or `not_inferred`; acceptance is
      decided only in the PR-7 acceptance record, not by the manifest.
- [ ] Operator/date UTC recorded; device reachable without root requirement for the harness
      (root only if the operator's own tunnel startup/caps probe needs it; harness itself does
      not require root).
- [ ] Required device/kernel details captured in `manifest.txt` and the evidence log:
      `uname -a`, `uname -m` + `endianness` (mapping in §2.2), kernel release/version and build
      string (`/proc/version`), `hostname`, `/proc/cpuinfo` model/key lines (e.g. Cortex-A73 on
      ARM64; MT7621/`mips`/`mipsel` system type, ISA, BogoMIPS), `MemTotal` (`/proc/meminfo`),
      firmware/OpenWrt/BusyBox version, storage/tmpfs availability for artifacts, tun/tap and
      netns availability for the tunnel under test.
- [ ] Binary provenance: copy/paths of `fircd`, `tunvless` (and any helper) recorded via
      `MANIFEST_BINARIES`; hashes match the intended build/commit; build flags/arch noted.
- [ ] Config provenance: `CONFIG_PATHS` lists router config/state files (e.g. tunnel config,
      `.policy` path if present); hashes recorded; policy mode explicitly noted:
      - legacy D1 baseline: `FIRC_DESYNC_POLICY` unset (production default stays legacy D1),
      - policy Auto: `FIRC_DESYNC_POLICY=1` (still gated; default switch is separate).
- [ ] PR-0 script: external executable path recorded in `PR0_DESYNC_RESOURCES`; manifest
      `PR0_DESYNC_RESOURCES_SHA256` matches the intended PR-0 file (not copied/modified).
- [ ] Fixed fixtures/seeds recorded and left unchanged (no PR-0 oracle/fixture edits):
      - `src/tunvless/tests/fixtures/d2_flow.snap` (13403 B, SHA-256
        `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4`)
      - `d2_raw.snap` (13467 B,
        `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f`)
      - `d2_raw_exec.snap` (13590 B,
        `a3b9d50d0369faa0e33ae99b804d4cc735b179c07eb0c7d408b2ea27a0298d66`)
      - `d2_set512.snap` (519578 B,
        `3a2454c4267f334fb3c60316a4d06b0b9c4d2d57a4ca8029d2adfabef45f768a`)
      - `src/tunvless/tests/desync2/fixtures/d2_tlsrec.snap` (13427 B,
        `e733923d805b1e5c825186da30bd860779ab03d088d9ec45d38d3c1909496095`)
      - any synthetic workload generator/fixture seed and N/stream parameters must be fixed,
        recorded in the evidence log, and identical across baseline and policy runs.  Do not
        regenerate or modify PR-6/PR-0 fixtures for a device run.
- [ ] Driver plan: external client/peer host(s), commands, duration (wrapper `sleep`), stream
      count, N idle TCP, pool-saturation generator seed, raw/flow fixture selection, and time
      sync are written down before running; load stays off the router box (box CPU includes
      wrapped driver if on-router).
- [ ] Hardware/OS condition: target 5.4-class ARM64 (NC-1812/Cortex-A73) or MIPS/MIPSEL 3.4
      router; record kernel version, endianness, RAM, and whether runtime raw caps are present
      (caps probe output/log) and whether D2 raw strategies are expected to be available or
      explicitly refused (`flow-only` on MIPS 3.4/no-NO_WP).
- [ ] Artifact root on writable filesystem with enough space for TSV + logs; `TMPDIR` writable;
      retention/archival location prepared (§8).

### 5.2 NC-1812 ARM64 / Cortex-A73 checklist (target 5.4-class kernel)

Device metadata (fill from `manifest.txt`; status **UNRUN**):

| Item | Required record | Status |
| --- | --- | --- |
| Device / operator / UTC date | `DEVICE_LABEL`, operator name, `manifest.txt` `date_utc` | **UNRUN** |
| SoC/arch/endianness | `arch`/`uname_m` (`aarch64`/`arm64`), `endianness=little`, Cortex-A73 / NC-1812 board/model | **UNRUN** |
| Kernel / rootfs | `kernel`, `/proc/version`, 5.4-class confirmation, OpenWrt/BusyBox version | **UNRUN** |
| Memory | `mem_total_kb`, free RAM at idle | **UNRUN** |
| Binaries | `fircd` + `tunvless` paths/hashes, build/commit | **UNRUN** |
| Configs / policy mode | `CONFIG_PATHS` hashes; legacy vs `FIRC_DESYNC_POLICY=1`; `.policy` start path | **UNRUN** |
| PR-0 script | `PR0_DESYNC_RESOURCES` path + recorded SHA-256 | **UNRUN** |
| Fixed fixtures/seeds | Snapshot fixture name/hash; raw caps probe result; driver parameters/seeds | **UNRUN** |
| Runtime raw caps | Raw supported (raw scenarios allowed) or explicitly unavailable with refusal log | **UNRUN** |

Scenario status matrix (all **UNRUN**):

| # | Scenario (`run_scenario.sh` label) | Gate | Captures required | Status NC-1812 ARM64 | Baseline/D1 and policy runs | Measured values |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `idle-after-ready` (`sleep 120`) | M2/M3/M5 | manifest, samples, per-pid, summary, counters before/after, PR-0 summary | **UNRUN** | legacy D1 + policy Auto (fresh start for HWM) | pending (**UNRUN**) |
| 2 | `first-connection` (`sleep 30` + external client) | M2/M3 | as #1 + driver log/seed | **UNRUN** | legacy D1 + policy Auto | pending (**UNRUN**) |
| 3 | `collection-plan` (`sleep 30` + external client) | M2/M3/M4 seam | as #1 + fixture/seed | **UNRUN** | policy Auto (D2 fixture) | pending (**UNRUN**) |
| 4 | `steady-1` (`sleep 60` + external 1-stream driver) | M2/M3 | as #1 + exact driver command/duration | **UNRUN** | direct/D1 baseline + policy Auto | pending (**UNRUN**) |
| 5 | `steady-4` (`sleep 60` + external 4-stream driver) | M2/M3 | as #4 | **UNRUN** | direct/D1 baseline + policy Auto | pending (**UNRUN**) |
| 6 | `many-idle-tcp` (`sleep 60` + external fixed-N driver) | M2/M3 | as #1 + N/seed/driver | **UNRUN** | direct/D1 baseline + policy Auto | pending (**UNRUN**) |
| 7 | `pool-saturated` (`sleep 60` + fixed-seed generator) | M2/M3 | as #1 + generator seed/parameters | **UNRUN** | policy Auto (+ D1 baseline where comparable) | pending (**UNRUN**) |
| 8 | `mixed-d1-d2` (`sleep 60` + 2+ tunnels external drivers) | M2/M3/M5 | as #1 + per-tunnel config hashes/ledger counters | **UNRUN** | mixed D1 + D2 policy/direct | pending (**UNRUN**) |
| 9 | `raw-active` (`sleep 60` + external raw fixture) — only if caps | M2/M3 | as #1 + raw lease/fd counters + caps probe | **UNRUN** | policy raw + flow-only/D1 baseline | pending (**UNRUN**) |
| 10 | `startup-idle` (fresh start) | M1/M2 | HWM peak + startup counters + allocator gate reference | **UNRUN** | policy Auto fresh start vs D1 baseline | pending (**UNRUN**) |
| 11 | `m5-return-leak` (idle → stress/clear/restart → idle) | M5 | before/after idle summaries + counters + temp/fd/thread checks | **UNRUN** | policy Auto (+ legacy D1 neighbor check) | pending (**UNRUN**) |

### 5.3 MIPS/MIPSEL 3.4 router checklist

Device metadata (fill from `manifest.txt`; status **UNRUN**):

| Item | Required record | Status |
| --- | --- | --- |
| Device / operator / UTC date | `DEVICE_LABEL` (include `mips` or `mipsel`), operator, `date_utc` | **UNRUN** |
| Arch/endianness | `uname -m`: `mips` (big) or `mipsel` (little); `endianness` from manifest; 32-bit MIPS SoC/model | **UNRUN** |
| Kernel / rootfs | `kernel` / `/proc/version`; 3.4-class confirmation; OpenWrt/BusyBox version | **UNRUN** |
| Memory | `mem_total_kb`, free RAM at idle | **UNRUN** |
| Binaries | `fircd` + `tunvless` paths/hashes, build/commit, 32-bit/BE or LE artifact | **UNRUN** |
| Configs / policy mode | `CONFIG_PATHS` hashes; legacy vs `FIRC_DESYNC_POLICY=1`; `.policy` start path | **UNRUN** |
| PR-0 script | `PR0_DESYNC_RESOURCES` path + recorded SHA-256 | **UNRUN** |
| Fixed fixtures/seeds | Snapshot fixture name/hash; flow-only fixture selection; driver parameters/seeds | **UNRUN** |
| Raw capability | 3.4/no-NO_WP: raw unavailable locally -> explicit refusal, no socket-only fallback, no raw socket/lease; flow-only D2 works | **UNRUN** |

Scenario status matrix (all **UNRUN**):

| # | Scenario (`run_scenario.sh` label) | Gate | Captures required | Status MIPS/MIPSEL 3.4 | Baseline/D1 and policy runs | Measured values |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `idle-after-ready` (`sleep 120`) | M3/M5 | manifest, samples, per-pid, summary, counters, PR-0 summary | **UNRUN** | legacy D1 + policy Auto (fresh start for HWM) | pending (**UNRUN**) |
| 2 | `first-connection` (`sleep 30` + external client) | M3 | as #1 + driver log/seed | **UNRUN** | legacy D1 + policy Auto | pending (**UNRUN**) |
| 3 | `collection-plan` (`sleep 30` + external client) | M3/M4 seam | as #1 + flow-only fixture/seed | **UNRUN** | policy Auto flow-only (D2 fixture) | pending (**UNRUN**) |
| 4 | `steady-1` (`sleep 60` + external 1-stream driver) | M3 | as #1 + exact driver command/duration | **UNRUN** | direct/D1 baseline + policy Auto | pending (**UNRUN**) |
| 5 | `steady-4` (`sleep 60` + external 4-stream driver) | M3 | as #4 | **UNRUN** | direct/D1 baseline + policy Auto | pending (**UNRUN**) |
| 6 | `many-idle-tcp` (`sleep 60` + external fixed-N driver) | M3 | as #1 + N/seed/driver | **UNRUN** | direct/D1 baseline + policy Auto | pending (**UNRUN**) |
| 7 | `pool-saturated` (`sleep 60` + fixed-seed generator) | M3 | as #1 + generator seed/parameters | **UNRUN** | policy Auto (+ D1 baseline where comparable) | pending (**UNRUN**) |
| 8 | `mixed-d1-d2` (`sleep 60` + 2+ tunnels external drivers) | M3/M5 | as #1 + per-tunnel config hashes/ledger counters | **UNRUN** | mixed D1 + D2 flow-only policy | pending (**UNRUN**) |
| 9 | `raw-refusal` (flow-only scenario + raw candidate attempt) | M3 | explicit refusal log/reason; no socket-only fallback; no raw fd/lease; flow-only still relays | **UNRUN** | policy Auto flow-only | pending (**UNRUN**) |
| 10 | `startup-idle` (fresh start) | M1/M3 | HWM peak + startup counters + allocator/cross gate reference; MIPS reload theoretical budget noted only if measured | **UNRUN** | policy Auto fresh start vs D1 baseline | pending (**UNRUN**) |
| 11 | `m5-return-leak` (idle → stress/clear/restart → idle) | M5 | before/after idle summaries + counters + temp/fd/thread checks | **UNRUN** | policy Auto (+ legacy D1 neighbor check) | pending (**UNRUN**) |

### 5.4 Evidence capture and recording rules

- Run each scenario in its own artifact directory under `ARTIFACT_ROOT` (default
  `./desync2-artifacts` on the device, or an external/scratch path).  Keep all files listed in
  §2.4; do not edit `samples.tsv`/`per-pid.tsv`/`summary.txt` after the run.
- Check `exit.txt`: normal completion has `exit=<command exit>`, `sampler_exit=0`,
  `signal=none`, `interrupted=0`.  Check `counters-before.exit`/`counters-after.exit` are
  `exit=0` when counters are required; a nonzero hook exit invalidates that counter evidence
  even though the scenario exit code remains the command's.
- Record the artifact directory path + a tar/SHA-256 archive hash in the evidence log, plus the
  device checklist fields and driver parameters/seeds.  Device labels go through
  `DEVICE_LABEL`; never edit `target_device_acceptance` to true in a manifest.
- Treat every run on QEMU/TCG or a host as functional/harness verification only; it is never
  entered in the NC-1812 or MIPS device measurement columns.

## 6. M4 cross-QEMU functional runbook (functional only, not performance/acceptance)

M4 is **functional end-to-end only**.  Provisioned QEMU-system `aarch64`, `mipsel` and `mips`
guests (5.4+ kernel/rootfs with TUN/netns where available; raw only where runtime caps/kernel
support; MIPS 3.4 raw absent with explicit reason, via fake caps or a separately provisioned
3.4 guest/real device) run the existing netns harnesses.  **Do not use QEMU/TCG results for
RSS/HWM/CPU numbers, thresholds, or target-device acceptance; QEMU-system functional passes
never replace the NC-1812/MIPS device gates.**

Existing scripts on this branch (unchanged by this docs/harness change; see
`src/tunvless/tests/desync2/README.md` for topology and details):

- `src/tunvless/tests/desync2/run-netns.sh`: manual, flow-only Desync2 netns topology
  (`selftest` without root/network/binary, `flow` S5/N1/F4 flow matrix, optional `ipv6`, `d1`
  pinned + auto smoke, `all` = flow + ipv6 + d1).  Supports `TUNVLESS=<binary>` and
  `D2_ARTIFACT_DIR=<dir>`; exits 77 with a clear `SKIP` reason when environment lacks
  required tools/user namespaces/`/dev/net/tun`/iptables REDIRECT or the binary lacks the
  manual D2 CLI (`--desync2-id`), writing a skip result.
- `src/tunvless/tests/desync2/run-raw-netns.sh`: PR-5 privileged raw netns harness
  (`selftest` without root/network/binary, `flow` focused flow-only D2 + D1 pinned regression,
  `raw` privileged raw matrix, `all` = flow + raw); uses the same topology/helpers plus raw
  capture/fd-watcher checks (`rawcap.py`).

Both scripts exercise the manual D2/pinned D1 surfaces of PR-4/5; a policy-Auto functional
cross-QEMU run (PR-7 `FIRC_DESYNC_POLICY=1` path, policy events/clear/D2 rows) requires the
combined PR-6/7 tree and is **not** provided by these two scripts alone — that part of M4 remains
pending PR-7 executor/integration/CI scope and is not claimed here.

Inside each QEMU-system guest (shared repo mount or copied combined tree), after building the
guest-arch `tunvless`:

```sh
# No root needed:
sh src/tunvless/tests/desync2/run-netns.sh selftest
sh src/tunvless/tests/desync2/run-raw-netns.sh selftest

# Privileged netns cases (guest root or unshare -Urmn fallback handled by the script):
sudo sh src/tunvless/tests/desync2/run-netns.sh flow
sudo sh src/tunvless/tests/desync2/run-netns.sh ipv6
sudo sh src/tunvless/tests/desync2/run-netns.sh d1
sudo sh src/tunvless/tests/desync2/run-netns.sh all

TUNVLESS=out-desync2/tunvless D2_ARTIFACT_DIR=/tmp/d2-art-flow \
  sh src/tunvless/tests/desync2/run-netns.sh flow

sudo sh src/tunvless/tests/desync2/run-raw-netns.sh flow
sudo sh src/tunvless/tests/desync2/run-raw-netns.sh raw
TUNVLESS=out-desync2/tunvless D2_ARTIFACT_DIR=/tmp/d2-art-raw \
  sh src/tunvless/tests/desync2/run-raw-netns.sh raw
```

M4 checklist rows (all **UNRUN**):

| Guest / target | Kernel/rootfs requirement | Cases to run | Status | Skip/failure disposition |
| --- | --- | --- | --- | --- |
| QEMU-system `aarch64` | 5.4+ kernel, TUN/netns, iptables REDIRECT, raw caps where supported | `run-netns.sh` selftest/flow/ipv6/d1/all; `run-raw-netns.sh` selftest/flow/raw where caps; policy-Auto functional (pending harness/combined tree) | **UNRUN** | Exit 77 + reason recorded as environment-lacks-feature skip (not pass, not failure); real assertion failures fail the row. |
| QEMU-system `mipsel` | 5.4+ kernel, TUN/netns, raw only where caps; 32-bit LE golden bytes | `run-netns.sh` selftest/flow/ipv6/d1/all; `run-raw-netns.sh` selftest/flow/raw where caps; policy-Auto functional (pending) | **UNRUN** | Same; raw absent where no caps -> explicit refusal with reason; flow-only still required. |
| QEMU-system `mips` (big-endian) | 5.4+ kernel, TUN/netns, BE golden `.policy`/EWMA/registry/raw frames, raw only where caps | Same as `mipsel` (BE-specific golden bytes/decisions verified by pure/cross tests too); policy-Auto functional (pending) | **UNRUN** | Same; MIPS 3.4 raw behavior verified via fake caps or separately provisioned 3.4 guest/real device, not QEMU-user/TCG performance. |

Collect guest `result.json`, logs, pcap and meta from `D2_ARTIFACT_DIR`; record skip reasons (77)
separately from failures; never convert QEMU results into device budgets or thresholds.

## 7. Baseline-first thresholds, tightening policy and M5 return/leak gates

- **Thresholds only after baseline.**  First collect direct tunnel/D1 legacy baselines and policy
  Auto runs with identical configs/fixtures/seeds on each target device; then record the
  agreed per-scenario thresholds in the PR-7 acceptance record.  Until then, device tables stay
  `UNRUN`/pending and no numeric pass/fail threshold is invented here.
- **Tighten structural caps, never widen silently.**  If a measured scenario exceeds budget,
  first tighten structural caps via coordinated changes (policy live pool, saver snapshot/
  retained versions, learner queue/scratch, intro ledger, save interval, saver buffers; PR-1
  64/512 KiB limits only with coordinated PR-1/4/5 test changes) and re-run the baseline; never
  add a global thread/traffic/cgroup lock and never loosen budgets without an explicit owner
  decision recorded in the acceptance/provenance docs.
- **Keep D1/legacy green.**  PR-0 oracle/D1-only equivalence, legacy default behavior
  (switch unset) and PR-0 fixtures remain untouched and green; any structural tightening must
  preserve them.
- **M5 gate.**  Run idle baseline, stress/start-stop/clear/probe/restart cycle (fixed seed),
  then idle again; require policy/saver/learner/registry/ledger/raw/temp/fd/thread counters to
  converge to working set, no temp files or dangling snapshots, RSS returning to working set,
  event loop responsive under slow saver, and D1/neighbor tunnel unaffected.  M5 device status
  is **UNRUN** here.

## 8. Provenance, artifacts and retention

- Every `run_scenario.sh` artifact directory contains `manifest.txt` (device/host metadata,
  git HEAD, binary/config/script/PR-0 hashes, selector/interval, `DEVICE_LABEL`,
  `target_device_acceptance=false` or `not_inferred`), `scenario.txt`, raw `samples.tsv` and
  `per-pid.tsv`, `summary.txt`, `sampler.log`, `sampler.exit`, `exit.txt`, and either
  `command.log` (direct) or `pr0-resources.txt` + `pr0-resources.stderr` (PR-0 mode), plus
  `counters-before/after.txt/.exit` when `COUNTERS_CMD` is set.
- Artifacts are written outside git (default `./desync2-artifacts` on the device or an
  external/scratch store); do not commit device artifacts to the repository.  Archive each
  accepted run directory (e.g. tarball + SHA-256) into the PR-7 evidence store and reference its
  path/hash and `manifest.txt` in the acceptance record; retain raw TSV/summaries/manifests/logs
  through final MVP acceptance, independent audit and the project's retention period, and redact
  host serials/MACs if shared externally.
- This change itself ran no physical-device, QEMU-system or PR-7 acceptance gate.  Production
  Auto default remains legacy D1 behind `FIRC_DESYNC_POLICY=1` until PR-7 probe-only, device and
  RSS/HWM gates pass and a separate default-switch commit is made; no PR-7 acceptance is
  claimed by this harness or runbook.
