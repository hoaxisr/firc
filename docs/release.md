# Releasing the router (`--release`)

A stopped `fircd` keeps its `FORWARD` barrier and the unreachable route of the
fake-address pool, so clients that still hold fake addresses cannot leak
traffic. A killed `fircd` leaves all of its rules. Another engine must not start
on top of either.

```text
fircd --config /opt/etc/firc/firc.conf --release
```

## What it does

- Removes every chain of ours and the jumps to them, the barrier included, for
  IPv4 and IPv6. If `chainPrefix` was changed, the chains with an earlier prefix
  go too.
- Deletes the connections that carry a group's mark. A connection with the
  handled bit alone is not ours and stays.
- Removes our ip sets, ip rules and tagged routes, the pool route included. The
  firmware copies the pool route into its policy tables; the copies go too.
- Keeps the configuration, `fields.state`, `pool.state`, `last-run`, the router's
  OpkgTun records and the RCI token. The next start works as after a stop.

`--purge` does the same and also removes the state files, the OpkgTun records
and the token.

## Exit status

| Status | Meaning |
| ------ | ------- |
| 0 | Nothing of ours is left. A repeated call also returns 0. |
| 1 | Not everything is gone. The log names the reason. With the lock held by another `fircd`, nothing was touched. |
| 2 | Usage error. A `fircd` without this command also returns 2. |

`--release` does not combine with `--purge` or `--ready-fd`.

If the conntrack socket cannot be opened, the connections stay. `fircd` logs a
warning and returns 0 when the other steps succeeded.

DNS connections that firc redirected to its own port carry no mark. They stay
until they time out.

If the firmware rebuilds a policy table while the command runs, it can write a
copy of the pool route after the command has ended. The next `--release` removes
it.

## Caller

Stop `fircd` and wait for it to exit, then run `--release`. Start another engine
only after status 0. After status 1 the command can be repeated.
