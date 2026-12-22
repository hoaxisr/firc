# Readiness descriptor (`--ready-fd`)

`fircd` can report startup completion to a supervisor through an inherited file
descriptor. The channel is optional; without `--ready-fd` standalone behaviour
is unchanged.

```text
fircd --config /opt/etc/firc/firc.conf --ready-fd 7
```

## Daemon side

- `--ready-fd <fd>` takes a plain decimal descriptor number. The descriptor must
  already be open and writable and must be at least 3; stdin/stdout/stderr are
  not accepted. A malformed value, a closed or read-only descriptor, a duplicate
  option, or combining the option with `--purge` or `--release` is a usage error: `fircd`
  prints usage and exits with status 2 before starting any subsystem.
- The descriptor is parsed before configuration, threads, sockets, or child
  processes are created. `fircd` sets `FD_CLOEXEC` on it immediately, so
  `tunvless`, self-restart helpers, and any other exec'd child never inherit it.
  It also sets `O_NONBLOCK` so the readiness write cannot block.
- After all mandatory subsystems have started successfully — event loop, DNS
  pipeline, netfilter base chains and engines, fake-IP pool, routes, DNS proxy,
  listeners, HTTP/Unix servers, tunnel supervisor and list worker, and the
  netfilter committer — and immediately before entering the event loop,
  `fircd` writes exactly one byte, ASCII `'1'` (`0x31`), then closes the
  descriptor. It retries `write(2)` only on `EINTR`.
- If that write fails (`EPIPE`, `EAGAIN`, another I/O error), `fircd` still
  closes the descriptor, logs a warning, and continues running the daemon.
  Nothing is written, so the supervisor must treat EOF without the byte as a
  failed readiness report.
- Any fatal startup error before readiness closes the descriptor without a
  byte. Most paths do this explicitly at the start of teardown; earlier failures
  close it when the process exits. `fircd` then exits with a non-zero status.
- After the byte is sent the channel is closed and never reused. There are no
  further messages and no protocol version.

Readiness is independent of the diagnostic line `service started`, of log
output, and of the existence of `/tmp/firc/firc.sock`: the Unix socket is
created earlier, and the log line is not a protocol.

## Supervisor side (Rust consumer contract)

1. Create a pipe. Keep the read end close-on-exec in the supervisor. Pass the
   write end to `fircd` as a descriptor >= 3, clearing close-on-exec for that
   descriptor only in the spawned child (for example with `posix_spawn` file
   actions or `pre_exec`), then add `--ready-fd <write_fd>`. Close the
   supervisor's copy of the write end immediately after spawn.
2. Wait for the read end to become readable, or for the provided deadline to
   expire. Readiness is event-driven; do not poll the descriptor or the socket
   with timers.
3. Interpret the first read event:
   - one byte `'1'` (and no extra bytes): **ready**;
   - one byte other than `'1'`, or more than one byte: **protocol error**;
   - EOF (`read` returns 0) before any byte: **closed without readiness**.
     The daemon may have exited on a fatal startup error, or it may still be
     running after a failed readiness write. Stop/reap the child and report
     failure either way.
   - deadline expired: **startup timeout**. The overall startup budget belongs
     to the supervisor; `fircd` does not enforce one.
4. A child exit observed before readiness is an **early exit**; it also closes
   the descriptor, so read EOF and the child status together before deciding
   the failure reason. The exit status distinguishes a normal non-zero failure
   from a signal.
5. After reading `'1'` the supervisor may close its read end; the daemon has
   already closed the write end. Never wait for the socket or parse logs to
   decide readiness.

The flag exists only in builds that contain this change. It does not change
`--version` or the package version; a consumer that needs to gate launch on the
feature must use a known released package version or a separately agreed
capability marker rather than assuming that every build of an older version has
the flag.
