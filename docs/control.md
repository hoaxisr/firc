# tunvless control protocol

`tunvless --control` runs one tunnel and is driven by another program over its
standard streams: node links go in on stdin, events come out on stdout as JSON
lines, and log text goes to stderr. fircd drives it this way; any other program
can do the same. This page describes what the code does today.

## Public and internal

The public part is what this page describes in full: the start, the node list,
the `nodes`, `wake`, `first`, `net` and `inbounds` commands, node selection by latency
and by download speed, and the events `ready`, `nodes`, `refused`, `active`,
`node_up`, `node_down`, `check`, `no_node`, `pins_full`, `inbound`, `inbounds`,
`ibytes`, `bw` and `bw_node`.

The rest exists for fircd only and may change in any release without notice:

| Part | Commands | Events |
|---|---|---|
| kernel TCP (fircd's fake-address pool and its `REDIRECT` chain) | `map`, `mapall`, `close` | `map`, `close`, `miss`, `bytes` |
| service checks | `svc` | `svc` |
| desync (`--desync`, `--desync-check`) | `pins`, `pinall`, `epoch`, `clear`, `fallback`, `list`, `forget`, `order` | `pins`, `pinlost`, `dsy`, `dsyrow`, `dsyend`, `dsyown` |
| open flows | `flows` | `flow` lines, `flowend` |

They are internal because each one only makes sense against fircd's own state
(its address pool, its group checks, its desync memory files), and freezing them
would freeze fircd. A client must ignore any event type it does not know.

## Versions

`ready` carries `proto`, the protocol version (now 1), and `version`, the
binary's version: `tunvless -V` prints `tunvless <version>`, and `version` is
the part after the space. Within one `proto`:

- new event types, new fields in an event, new `code` values and new options
  may appear; ignore what you do not know;
- no public event, field, command or option is removed or renamed, and no
  field changes its type or meaning.

Any other change to the public part raises `proto`. A client that sees a `proto`
it does not know should stop and say so. The internal part has no such promise.

`nodes`, `refused`, `check`, `active` and `no_node` can come before `ready`, so
before `proto` is known. Read those lines leniently (ignore unknown fields and
types, as always), keep what you understood, and once `ready` arrives with a
`proto` you do not know, stop the process and discard them.

## What it needs without fircd

- Linux with the TUN driver: `/dev/net/tun` must exist (`modprobe tun` on
  Keenetic, as firc's init script does).
- `CAP_NET_ADMIN` in the network namespace: creating the device, its addresses,
  `--route`, `--mark`. Root has it. A user namespace works too
  (`unshare -Urn`), which is how the examples here were run.
- `--bind-dev` needs `CAP_NET_RAW` on kernels before 5.7.
- `--tcp-port` below 1024 needs `CAP_NET_BIND_SERVICE`.
- The parent must not be PID 1 (see Start). Run it from a supervisor process,
  not as a systemd unit's main process or a container's entrypoint.
- The binary from a firc release is linked against Entware's C library
  (`/opt/lib/ld.so.1`, or `/opt/lib/ld-linux-aarch64.so.1` on aarch64); it runs
  where Entware is installed.

tunvless does not route anything into the device by itself. Either pass
`--route CIDR` (it adds the routes once the device is up, in `--table N` or the
main table) or add your own routes and rules after `ready`. Keep the tunnel's
own connections to its servers out of the tunnel: with `--mark N` and an `ip
rule` for that mark, with `--bind-dev IFACE`, or let tunvless add a host route
for each server through its current gateway (it does that only for servers that
a `--route` covers, when neither `--mark` nor `--bind-dev` is given, and removes
those host routes when it stops).

## Start

```
tunvless --control [options]
```

The options are the ones `tunvless --help` lists; the ones that matter here:

| Option | Default | Meaning |
|---|---|---|
| `-d, --dev NAME` | `tunvless0` | device name |
| `-a, --addr CIDR` | `203.0.113.1/32` | device IPv4 address; its IPv6 twin is added while an active node carries IPv6 |
| `-A, --active N` | 1 | nodes kept active at once, 1 to 8 in control mode |
| `--by MODE` | `connection` | how new connections are spread over active nodes: `connection`, `site`, `site-client` |
| `--interval S` | 60 | check period of each active node, 5 to 86400 |
| `--silence S` | 20 | reset a connection whose server is silent this long, 0 = never |
| `-t, --timeout S` | 8, 5 with `--select latency` | one node check's timeout: 1 to 600, at most 60 with `--select latency` |
| `--check-url URL` | 1.1.1.1:80, then 8.8.8.8:80 | what a node check asks through the node; up to 8, see Node checks |
| `--check-status S` | 200-299 | accepted HTTP codes for `--check-url`: `*`, or up to 16 three-digit codes and ranges (`204`, `200-299`) separated by `,` or `/`; setting it turns on the several-URL check; without `--check-url` it exits 2 |
| `--interrupt MODE` | `dead` | which open connections are reset when a slot changes its node, see Node checks |
| `-n, --node N[,N...]` | every node | candidates out of the first list, by node number, in this order; a number past the list exits 2; a `nodes` command replaces them with its whole list |
| `--select MODE` | `order` | `order` or `latency` |
| `--no-retry` | off | exit instead of retrying when no node resolves or answers at start |
| `-m, --mark N` | none | `SO_MARK` on the sockets to the servers |
| `-b, --bind-dev IFACE` | none | send the sockets to the servers out of IFACE |
| `-r, --route CIDR` | none | route CIDR into the device once it is up; repeatable; `default` means 0.0.0.0/1 and 128.0.0.0/1 |
| `-T, --table N` | main | routing table for `--route` |

Refused in control mode, exit code 2: node links or files on the command line,
`--list`, `--probe`, `-A` above 8, and any bad option value.

At start tunvless closes every inherited file descriptor above 2, asks the
kernel to send it `SIGTERM` when its parent dies, and exits 1 at once if its
parent is already PID 1, with one `tunvless[error]` line on stderr and nothing
on stdout. The kernel sends that signal when the thread that started tunvless
exits, not only when the whole parent process does: start it from a thread
that lives as long as the tunnel (the main thread, or a supervisor thread that
never ends first).

Then it reads the first node list from stdin: one link per line, ended by an
empty line or by the end of stdin. Links are `vless://`, `hysteria2://`,
`hy2://` or `tt://`. Every line gets an answer before anything else is done:
a `refused` event for each line it cannot use, then one `nodes` event. If no
line was usable it writes `tunvless[error]: no usable node` to stderr and exits 2.

It then resolves the nodes' host names, checks the candidates in order and
brings the device up with the first one that answers. A single node is used
without a check. A device that cannot be created ends the process with exit 1
and an error line, before `ready`. While no node answers it sends `no_node`
and retries after 5 s, doubling to 60 s, forever (or exits 1 with
`--no-retry`). `ready` comes when the device is up. `check`, `active` and `no_node` can all come before `ready`.

Commands are read only after `ready`. Lines written earlier wait in the pipe.

## Framing

- stdin: lines ended by `\n`; a `\r` before it is dropped. A command is either
  one line (`net`) or a word line, body lines, and an empty line. Empty lines
  between commands are skipped.
- stdout: one JSON object per line, ended by `\n`, at most 1024 bytes including
  the newline. Lines are written under one lock, so they never interleave, and
  a line that size is written whole on a pipe. Keys come in a fixed order, but
  do not rely on it. The one exception answers the internal `flows` command
  only: each `flow` line is plain words separated by spaces,
  `flow REQ tcp|udp SRC SPORT DST DPORT node N|fallback|strategy ID`.
- Read stdout all the time. Writes to it block, and the threads that write
  events also carry traffic: a client that stops reading stalls the tunnel.
- stdout must be a blocking descriptor: a write that fails with `EAGAIN`
  drops the rest of that line, so a non-blocking pipe can cut lines.
- When stdout is closed, tunvless keeps running and drops every event (`SIGPIPE`
  is ignored, the writes fail with `EPIPE`).
- Strings are JSON-escaped (`"`, `\` and bytes below 0x20). Valid UTF-8 is
  copied as it is; every byte that does not start a valid UTF-8 sequence
  (overlong forms and surrogates included) becomes U+FFFD. Every line is valid
  UTF-8 and stays within 1024 bytes.
- Node names are cut to 100 bytes on input. A `code`'s `arg` is at most 63
  bytes, `refused.why` at most 127; any other string is cut to 255 bytes on a
  UTF-8 boundary. Escaping can shorten them further: a JSON string field is
  kept within about 300 bytes (100 for `arg`), so a string full of characters
  that need escaping or replacing keeps fewer of them.
- stderr is free text for people. A line starting `tunvless[debug]`,
  `tunvless[info]`, `tunvless[warn]` or `tunvless[error]` carries that level.
  Its wording changes freely; do not parse it. Links never appear on any stream.

## Links

One link per line. Rules for every table below:

- Keys and values are case-sensitive. A parameter without `=`, or one not in
  the tables, is ignored. A parameter given twice keeps its last value, except
  that pins add up and `allowInsecure` stays on once set.
- Values and the `#` fragment are percent-decoded: at most 511 raw bytes of a
  value are taken, decoded, then cut to the field's size (bytes) without a word.
- A host that leads nowhere makes the link `unusable` ("nobody to answer"):
  empty, `0.0.0.0`, `255.255.255.255`, `127.0.0.0/8`, `::`, `::1`,
  `::ffff:127.x.x.x` (a `tt://` address like that is skipped instead).
- `refused` `parse`: not a known scheme, or a `vless://` or `hysteria2://`
  link whose address cannot be read (no `@`, no port, a port outside 1 to
  65535, a reversed port range); its `why` is always the same text.
  `unusable`: the address was read but the link cannot be used, and every
  `tt://` link that does not decode; `why` names the reason.
- Size: no limit on a `vless://` or `hysteria2://` line beyond the 4 MiB of a
  list (a node with `fm` must fit in 32 KiB once written back as a link); a
  `tt://` link must be under 32 KiB.
- Certificate pins (`pcs`, `pks`, `pinSHA256`): hex SHA-256 (colons allowed),
  comma-separated; a bad pin makes the link unusable.

### `vless://`

`vless://ID@HOST:PORT?PARAMS#NAME`. ID: a UUID (32 hex digits, hyphens
optional) or a string of 1 to 30 characters, hashed into one as Xray does;
anything else is unusable. HOST: a name, an IPv4 address or `[IPv6]`.

| Parameter | Values | Default | Limit, and else |
|---|---|---|---|
| `type` | `tcp` (`raw`), `grpc`, `xhttp`, `ws` (`websocket`), `httpupgrade` | `tcp` | another value: unusable |
| `security` | `none`, `tls`, `reality` | `none` | another value: unusable |
| `sni` | TLS server name; `reality`: the camouflage name | `tls`: HOST, none for an IP; `reality`: none; unused with `none` | 127 bytes |
| `fp` | `firefox`; anything else is Chrome | Chrome | `--fp` overrides it |
| `pbk` | REALITY public key, base64url | | 63 bytes; required with `reality` |
| `sid` | REALITY short id, hex | empty | 31 bytes |
| `pqv` | REALITY ML-DSA-65 key | | bad: unusable |
| `flow` | `xtls-rprx-vision`, `xtls-rprx-vision-udp443`; any non-empty value is Vision | none | 31 bytes; with `type` not `tcp`: unusable |
| `encryption` | `none` or a VLESS encryption value | `none` | bad: unusable |
| `path` | ws, httpupgrade, xhttp path; a missing leading `/` is added | `/` | 127 bytes; ws, httpupgrade: a control byte, `#`, a leading `//`, a `:` before the first `/`, (ws) a bad `%XX`: unusable; `?ed=N` is taken out as early data |
| `host` | ws, httpupgrade: the Host header; xhttp: `:authority`; gRPC ignores it | `sni`, else the address | 127 bytes |
| `authority` | gRPC: `:authority` | `tls`: `sni`; without REALITY a domain HOST; else HOST:PORT | 127 bytes; a blank or a control byte: unusable |
| `serviceName` | gRPC path `/NAME/Tun` (`/NAME/TunMulti` with `mode=multi`); starting with `/`: the whole path, its last part `NAME` or `NAME\|MULTINAME`; what a path cannot hold is sent as `%XX` | empty: `//Tun` | 63 bytes |
| `mode` | gRPC: `multi`, else gun; xhttp: `auto`, `stream-one`, `stream-up`, `packet-up` | gun; xhttp `auto` | another xhttp mode: unusable |
| `headers` | ws, httpupgrade, xhttp, gRPC: `Name: value` lines, each ended by `\n`, one space after the colon | none | values under 192 bytes; `Host`, a bad line: unusable; gRPC sends only `User-Agent` (`chrome`, `firefox`, `edge`, `safari`, `curl`, `golang` name a look); tcp ignores it |
| `idle_timeout` | gRPC: seconds of silence before a PING | no PING | 10 at least |
| `health_check_timeout` | gRPC: seconds to wait for the answer to a PING; alone it sets `idle_timeout=10` | 15 | |
| `permit_without_stream` | gRPC: `1`, `true`, `yes`; alone it sets `idle_timeout=10` | off | |
| `initial_windows_size` | gRPC: the stream window in bytes | the browser's | 65535 and less: the default |
| `headerType` | `http` | none | with `tcp`: unusable |
| `extra` | xhttp: Xray's xhttp settings as JSON; unknown keys ignored | | unusable values: unusable |
| `pcs` | `tls`: certificate pins | | 16 |
| `pks` | `tls`: public-key pins | | 16 |
| `vcn` | `tls`: names to verify the certificate by | | |
| `ech` | `tls`: an ECHConfigList, base64 | | bad, or a DNS lookup: unusable |
| `allowInsecure`, `insecure` | `1`, `true`, `yes` | off | `tls`: unusable without `--insecure` |
| `fm` | a finalmask as JSON | none | |

### `hysteria2://`, `hy2://`

`hysteria2://AUTH@HOST[:PORTS][/]?PARAMS#NAME`. AUTH: the password, required,
at most 510 bytes. PORTS: one port, or ports and ranges (`443,20000-30000`, at
most 32 ranges) to hop over; without it 443. `type` and `security` are ignored.

| Parameter | Values | Default | Limit, and else |
|---|---|---|---|
| `sni` | TLS server name | the host name, none for an IP | 127 bytes |
| `insecure`, `allowInsecure` | `1`, `true`, `yes` | off | unusable without `--insecure` |
| `pinSHA256`, `pcs` | certificate pins | | 8 |
| `vcn` | one name to verify the certificate by | | a list: unusable |
| `obfs` | `salamander`, `gecko` | none | another value: unusable |
| `obfs-password` | the password of the obfuscation | | 4 to 510 bytes, else unusable (even without `obfs`); required with `obfs` |
| `obfs-min-packet-size`, `obfs-max-packet-size` | with `obfs=gecko`: the size of a handshake datagram, bytes | 512, 1200 | 1 to 2048, the least not above the largest, else unusable; other clients may not read them |
| `upmbps`, `downmbps` | bandwidth to announce, Mbit/s | 0 (none) | 0 to 100000 |
| `mport` | more ports or ranges, added to PORTS | | |
| `hop` | seconds between hops, `N` or `A-B` (reversed is swapped) | 30; `0` or empty: 30 | below 5: unusable |
| `hopmode` | comma-separated `local`, `remote`, `once`, `ips` | `local,remote` with a port list | empty or another word: unusable |
| `hopips` | addresses with an optional `/prefix`, for `remote` or `once` | | 16 |
| `qp` | QUIC parameters | | 2048 bytes after compacting; bad: unusable |
| `fm` | a finalmask | | a TCP mask: unusable |
| `pks`, `ech` | | | unusable |

### `tt://`

`tt://` (or `tt://?`) and a base64url encoding of TrustTunnel's binary link,
without padding and without a `#` fragment: tag, length, value, each tag and
length a QUIC variable-length integer. Unknown tags are ignored. A value of
0x04, 0x07, 0x09, 0x0A or 0x10 outside its range, or one the table calls bad,
makes the link unusable.

| Tag | Field | Values | Default |
|---|---|---|---|
| 0x00 | version | 0 to 2 | |
| 0x01 | host name, a name not an IP; `name\|cert-name` names the certificate separately | at most 127 bytes | required |
| 0x02 | an address, `HOST:PORT` or `[IPv6]:PORT`, repeatable | past 64 dropped; ones leading nowhere skipped | one usable required |
| 0x03 | custom SNI, a name not an IP (not with `\|` in 0x01) | at most 127 bytes | the host |
| 0x04 | IPv6 through the node | 0 or 1 | 1 |
| 0x05, 0x06 | user, password | UTF-8 | required |
| 0x07 | skip certificate verification | 0 or 1; 1 needs `--insecure` | 0 |
| 0x08 | certificates to trust, DER one after another; given, the only roots | at most 16 and 16384 bytes | system roots (or `--ca`) |
| 0x09 | upstream protocol | 1 = HTTP/2; 2 = HTTP/3: unusable | 1 |
| 0x0A | anti-DPI | 0 or 1 | 0 |
| 0x0B | client_random prefix, `HEX` or `HEX/MASK` | even-length hex, at most 64 digits; empty mask: bad | |
| 0x0C | the name | UTF-8 | `TrustTunnel (host)` |
| 0x0D | DNS upstreams | read, not used; malformed: bad | |
| 0x0E | subscription URL | `https://` only; alone in a link: unusable | |
| 0x0F | client_random key | hex | |
| 0x10 | TLS profile | 0 to 6; 3 is Firefox, others Chrome | Chrome |

## Node names

The `node` field of events is the node's name: for `vless://` and
`hysteria2://` the `#` fragment, percent-decoded; for `tt://` its name tag, or
`TrustTunnel (host)`. It is cut to 100 bytes on a UTF-8 boundary, it may be
empty (a link without `#`), and it need not be unique: two links with the same
fragment have the same name. Use `index` to tell nodes apart; the name is for
people.

## Node numbers

Every distinct link (the exact line text) gets a number the first time it is
read, counting from 0 over the whole process: the first list, every `nodes`
command, and every link in an `inbounds` command. A link read again keeps its
number. A refused line gets none. The numbers are the `index` fields of the
events.

So a client can keep its own table: for each line it sent that has no `refused`
event, the line's text either has a number already or takes the next one. The
`next` field of each ack is the next number tunvless would give, which lets the
client check that it agrees.

Numbers are never reused and their memory (about 2.3 KB per link) is never
freed. A process fed a changing subscription for a long time grows; restart it
when the count gets large.

## Commands

### `nodes`

```
nodes
<link>
<link>

```

Replaces the set of candidate nodes with the links given, in this order of
preference. An empty body (`nodes` then an empty line) leaves no candidates.
The device stays; connections on a removed node keep running; a slot on a
removed node stays empty until the pool refills it from the new set, so with
`-A 1` new connections can be refused for that moment (up to one check
timeout).

Answer: `refused` for each bad line, then `nodes`, sent as soon as the lines are
read, before the new hosts are resolved.

### `wake`

```
wake
<link>

```

Asks for the named nodes (the exact link text, already known to the process) to
be retried now: every slot not up gets a retry and their down records are
cleared. Live slots are untouched; unknown links are skipped. No answer.

### `first`

```
first
<link>

```

The node chosen by hand: exactly one link, which must be first in the latest
`nodes` list (in order mode only; latency mode ignores it). While that list is
still being resolved the choice waits for it; a later `nodes` list with another
link first cancels it. The node is probed once; if it answers and passes again
every service URL it failed before, it takes the slot of the worst active node
(a dead slot first) and open connections finish on the old node. Otherwise
nothing moves. A node already active is left as it is, with no check. A body
that is not one link, an unknown link, or a link not first in the list is
ignored with a warning on stderr. No answer, apart from the node's `check`
with `hand` true; a node whose name does not resolve gets that `check` failed
with code `dns` once its list is finished.

### `net`

One line. Tells tunvless the network changed: every node that is down becomes
due for a check now. A second `net` within 30 s is held to the end of that gap.
No answer.

### `inbounds`

```
inbounds
<ipv4>:<port> <user> <password> <target>

```

Full replacement of the local proxy ports, at most 16 (an empty body closes them
all). Each port takes SOCKS5 and HTTP proxy clients on that IPv4 address,
which must be a real address: `0.0.0.0` is refused as `malformed`.

- `user` and `password`: percent-encoded (encode at least space, `%`, control
  bytes and DEL); `-` for none, `%2D` for a literal `-`; at most 255 bytes each
  once decoded, no NUL. Both or neither: a line with only one of them is
  refused as `malformed`.
- `target`: a link (that node only, numbered like any link), `*` (the whole
  pool), or `-` (no node: the port is open and refuses).

Answer: `refused` for each bad line, then `inbounds`, then one `inbound` event
per accepted line.

### End of stdin

When stdin closes, tunvless stops reading commands and keeps the tunnel running.
A command cut off by the end of stdin is dropped whole. To stop the tunnel, send
a signal.

## Events

Types are written as JSON types; "count" means a non-negative integer.

### `ready`

`{"type":"ready","proto":1,"version":"0.11.0","dev":"tv0","tcpPort":0,"tcpPort6":0}`

| Field | Type | Meaning |
|---|---|---|
| `proto` | count | the protocol version, see Versions |
| `version` | string | the binary's version, without the `tunvless ` that `-V` prints before it |
| `dev` | string | the device name |
| `tcpPort` | count | the redirected-TCP listener's port, 0 without `--tcp-port` or when its bind failed (internal) |
| `tcpPort6` | count | the same on IPv6, 0 when not open (internal) |

Sent once, when the device is up.

### `nodes` and `inbounds` (acks)

`{"type":"nodes","lines":3,"count":2,"refused":1,"next":2}`

| Field | Type | Meaning |
|---|---|---|
| `lines` | count | lines read in the list or command |
| `count` | count | distinct links taken (`nodes`), or inbound lines taken (`inbounds`) |
| `refused` | count | lines refused |
| `next` | count | the number the next new link would get |

One per first list, `nodes` command and `inbounds` command, after its `refused`
events.

### `refused`

`{"type":"refused","line":1,"code":"parse","why":"not a vless://, hysteria2:// or tt:// link"}`

| Field | Type | Meaning |
|---|---|---|
| `line` | count | line number in the list or command, from 1 |
| `code` | string | one of the codes below |
| `why` | string | text for people |

| `code` | When |
|---|---|
| `parse` | not a known link, or a `vless://` or `hysteria2://` address that cannot be read (see Links) |
| `unusable` | a link that cannot be used, every `tt://` that does not decode; `why` names the reason |
| `no_room` | no memory for another node |
| `too_long` | past 4 MiB of node lines in one list, or past 4096 lines of `inbounds` |
| `malformed` | an `inbounds` line without its four fields, or with a bad address or encoding |
| `limit` | more than 16 inbounds |

At most 4096 `refused` events per list or command; the `refused` count in the
ack is still exact. A repeated link is not refused.

### `active`

`{"type":"active","nodes":["a"],"index":[0],"v6":[false]}`

| Field | Type | Meaning |
|---|---|---|
| `nodes` | array of strings | names of the active nodes, at most 8 |
| `index` | array of counts | their numbers, same order |
| `v6` | array of booleans | whether each carries IPv6, same order |

Sent on every change of the active set, including to empty: `"nodes":[]` means
no node is live right now and new connections are refused until one is.

### `node_down`

`{"type":"node_down","node":"a","index":0,"why":"node refused the TCP connection (nothing listens on that port)","code":"tcp_refused"}`

| Field | Type | Meaning |
|---|---|---|
| `node` | string | node name |
| `index` | count | node number |
| `why` | string | text for people |
| `code` | string | the failed check's code, as in `check`; `other` when none is known |
| `arg` | string | the code's detail, as in `check`; only when not empty |

A node was dropped and a replacement is looked for. Once per node until it
comes back.

### `node_up`

`{"type":"node_up","node":"a","index":0}`

A node that was down answers again.

### `check`

`{"type":"check","node":"a","index":0,"ok":false,"handshake_ms":-1,"first_byte_ms":-1,"why":"…","code":"tcp_unreachable"}`

| Field | Type | Meaning |
|---|---|---|
| `node` | string | node name |
| `index` | count | node number |
| `ok` | boolean | the check passed |
| `handshake_ms` | integer | time to the node's handshake, -1 when not measured and always on a failure |
| `first_byte_ms` | integer | time to the first byte of the answer, -1 likewise |
| `why` | string | on a failure always; on a pass only when the single `--check-url` failed and a built-in target answered instead (it names the URL and why it failed) |
| `code` | string | on a failure only: see below |
| `arg` | string | on a failure, only when not empty: a detail for the code (a status, an alert number) |
| `hand` | boolean | `true` only on the check of a `first` choice; absent otherwise |

One per IPv4 node check, whoever made it: the start, a slot's periodic check, a
refill, a failback probe. IPv6 checks send nothing. A node the pool drops
because it could not be proven sends one more failed `check` with code
`unproven` and `arg` the count, right before `node_down`.

`code` values: `other`, `dns`, `tcp_refused`, `tcp_unreachable`,
`tcp_timeout`, `tls_timeout`, `tls_closed`, `tls`, `cert_chain`, `cert_pin`,
`decoy`, `upgrade_status`, `upgrade_timeout`, `upgrade`, `h2_refused`,
`h2_status`, `h2`, `venc_keys`, `venc`, `vless_no_data`, `hy2_no_answer`,
`hy2_auth`, `hy2_auth_timeout`, `quic_closed`, `quic`, `tt_auth`,
`tt_connect_timeout`, `target_unreachable`, `target_no_data`, `check_url`,
`check_url_not_http`, `check_url_no_tls`, `closed`, `bad_link`, `unproven`,
`finalmask`, `local`, `service` (a `first` choice failed again a service URL
it had failed before). New codes may be added; treat an unknown one as `other`.

### `no_node`

`{"type":"no_node","retry":5}`

`retry` count, 0 to 86400: no node answers; the next try is in this many
seconds. `0` means tunvless gives up and exits 1 (at start with `--no-retry`, or
when no candidate's name resolves and retrying is off).

### `pins_full`

`{"type":"pins_full"}`

The table of resolved host names (1024 names) is full: nodes with new host names
are left out until a restart. Once per process.

### `inbound`

`{"type":"inbound","port":1080,"state":"up","why":""}`

`port` count, `state` one of `up`, `busy` (the port could not be opened; `why`
has the system's text), `no-node` (the line's target is `-`). One per accepted
line of every `inbounds` command.

### `ibytes`

`{"type":"ibytes","port":1080,"rx":1234,"tx":567}`

Bytes moved through one inbound since its last `ibytes`: `rx` written to the
client, `tx` read from it, each 0 to 4294967295. At most once a second while
bytes move, sooner when a count reaches 2^31.

### `bw`

`{"type":"bw","running":true,"mode":"full","spent":8429568}`

| Field | Type | Meaning |
|---|---|---|
| `running` | boolean | a measurement run is going on |
| `mode` | string | `full` (every reachable node), `selected` (the active nodes, with `--bw-adaptive`), `recovery` (an active node proved slow and others are measured to replace it), `""` when not running |
| `spent` | count | bytes the downloads read this UTC day, headers included |

Sent with `running:true` when a run starts, after each sample and when a run
turns to `recovery`; with `running:false` and `mode:""` when it ends. A new
`nodes` list sends one `running:false` followed by a `bw_node` for every
candidate with a stored result.

### `bw_node`

`{"type":"bw_node","index":0,"node":"a","mbps":94.3,"bytes":8388608,"admitted":true,"why":"","age":0}`

| Field | Type | Meaning |
|---|---|---|
| `index` | count | node number |
| `node` | string | node name |
| `mbps` | number | the measured speed in Mbit/s, one decimal; 0.0 on a failure, except `bw_limited`, which keeps the earlier speed |
| `bytes` | count | body bytes the sample counted |
| `admitted` | boolean | the result passed (no error, above 0, and at least `--bw-min-mbps` when that is set); with `bw_limited` it is the earlier result's, so it can be `true` beside a `why` |
| `why` | string | `""` on success, else text for people |
| `code` | string | only when `why` is not empty: one of the codes below |
| `arg` | string | only with `code`, when not empty: the HTTP status for `bw_status` and `bw_limited` |
| `age` | count | seconds since the result was taken (0 for a fresh sample; older for a stored one) |

| `code` | When |
|---|---|
| `bw_status` | the URL answered a status other than 200, 206 or 429 |
| `bw_limited` | the URL answered 429; the node's earlier speed, time and `admitted` are kept; a node never measured before sends no `bw_node` |
| `bw_no_answer` | the request could not be sent, or no complete status line and headers came back, or the TLS connection to the URL's host was not answered |
| `bw_incomplete` | the body ended early, stayed under 1 MiB by the timeout, overran (see Selection by download speed), or its headers or chunks could not be read |
| `bw_failed` | a failure read back from `--bw-mem` after a restart |
| `bw_tls` | the URL's host did not answer TLS, or its certificate or handshake failed |
| any `check` code | the node itself failed before the download started (`tcp_timeout`, `tls`, …), or `local` |

Sent after each sample for a node that has a result, and after a new `nodes`
list (see `bw`). A sample that was not kept (see Selection by download speed)
sends the node's previous result.

## Node checks and latency

### What a check measures

A check is a real request through the node, not ICMP (TrustTunnel in order
mode is the exception, see the table). Each check opens a new connection to
the server; nothing is reused, so both times always include the connection's
setup. Host names are resolved once (at start and for each new
`nodes` list), so DNS is not counted. Times are milliseconds, -1 when not
measured.

What is asked through the node depends on `--check-url`:

- **None (the default).** A `GET /` to 1.1.1.1:80; any byte back passes. Only
  when the node came up but the target sent nothing is 8.8.8.8:80 asked. For
  VLESS and TrustTunnel the first target, the node's handshake included, gets
  half of `-t` (the handshake's own limit is that half rounded up to whole
  seconds), and the second target gets the rest over a new connection.
  Hysteria2 connects once with the whole `-t` (its `handshake_ms` counts from
  before the first address is tried) and splits what is left between the two
  targets on that connection.
- **One URL, no `--check-status`, at most 256 bytes, not an IPv6 literal
  host.** For `http://` a `GET` of the URL, which passes only on 204; for
  `https://` a TLS ClientHello to the host, which passes on any TLS record back.
  The URL gets half of `-t` (Hysteria2: half of what is left after the
  connect). When it fails although the node came up, the
  built-in targets above are asked with the rest: if one answers, the check
  passes, and its `why` names the URL and why it failed.
- **Several URLs (each at most 512 bytes), or `--check-status`, or an IPv6
  literal host, or one URL longer than 256 bytes.** A `HEAD` for
  each URL (duplicates once), 4 at a time, under one `-t` for all; a status
  outside `--check-status` (200-299 by default) fails the URL, the first
  failure stops the rest and fails the check, and no built-in target is asked.
  Both times are those of the slowest URL.

| Node and check | `handshake_ms` | `first_byte_ms` |
|---|---|---|
| VLESS | from the TCP connect to the end of the node's handshake: TCP, TLS or REALITY, and the transport's upgrade (WebSocket, HTTP upgrade, xhttp, gRPC) | from sending the VLESS request, which carries the target's request, to the first byte of the answer: includes the node's own connect to the target |
| Hysteria2 | from the start to the end of QUIC and the auth exchange | from sending the stream request, which carries the target's request, to the first byte back |
| any node, several URLs (see above) | the node's handshake for that URL's stream | from the stream through the node being open to the end of the status line; for `https://` this includes the TLS handshake with the URL's host |
| TrustTunnel, the start | TLS and HTTP/2 with the server | from writing the `GET` on the `CONNECT` stream, once the server answered the `CONNECT`, to the first byte back: the node's connect to the target is not in it |
| TrustTunnel, order mode, later checks | TLS and HTTP/2 with the server; nothing is asked through it, even with one `--check-url` | -1 |
| TrustTunnel, the start or order mode, a session passed within 5 s | -1 (passes without a request) | -1 |
| TrustTunnel, latency mode | as at the start | as at the start |

`first_byte_ms` is the number closest to what a user feels: one round trip to a
target through the node (for VLESS and Hysteria2 plus the node's own connect to
that target). `handshake_ms` is the cost of a new connection. On a plain node
(security=none) 50 ms away each way, both are one round trip: about 100 each.

`-t` is the check timeout: 8 s by default, 5 s in latency mode, where it may not
exceed 60.

### Order mode (`--select order`, the default)

The candidates are tried in list order; the first that answers is active. Only
active nodes are checked, every `--interval` seconds. A failed check is repeated
after 3 s and a second failure drops the node: `node_down`, then the next
candidates in list order are checked until one answers. `wake` and `net` make
dropped nodes due for a retry at once. Reserves are
checked only when a slot needs one, so in this mode `check` reports the active
nodes and the nodes tried for a slot, nothing else. `--failback` moves
connections back to an earlier node of the order once it answers again.

### Latency mode (`--select latency`)

The active nodes are checked every `--selected-check-interval` seconds (0, the
default, means every `--interval`). Every `--interval` a round checks the nodes
that are not active: up to 8 per round, the stalest measurement first, and up to
2 of them nodes that are down and due for a retry. At start all candidates are
checked, `-j N` at a time (4 by default, at most 64). So `check` reports every
candidate, each about once per interval.

Each node keeps a window of its last 6 `first_byte_ms` (a failure counts as the
timeout). A sample is bad when the check failed, took at least half the timeout,
or is at least the larger of 3 × baseline and baseline + 4 × `--tolerance`. The
baseline is a running average of the good samples (each new one weighs 1/8).
Two bad samples in the window make the node unstable; it is stable again once
the window holds at least 2 samples and none of them is bad. A full window of
6 bad but steady samples (no failure, none at half the timeout or more, the
slowest under twice the fastest) means the path got slower: when their median
is above the baseline, the baseline moves to it and they stop counting as bad.

The node's score is the mean of its samples without the worst one (the best 5
of 6, or all but one of a shorter window; a single sample is the score) plus
twice their mean absolute deviation, so a steady node beats a jittery one with
the same average. Candidates are ranked by, in order: the service-check fit
(internal, with `svc`), the speed tier (with `--bw-url`), stable before unstable before
not measured, the score, the list order. A stable reserve replaces an unstable
active node whatever their scores. Inside one stability class an active node is
replaced only when the reserve's score plus `--tolerance` (0 to 10000 ms,
default 50) is below the active node's score; between two unstable nodes the
margin is at least half the reserve's score. An unstable reserve never
replaces a stable active node.

### Connection resets (`--interrupt`)

When a slot changes its node, `--interrupt` says which open connections of the
old node are reset; the others keep running on it.

| the slot's old node | `off` | `dead` (default) | `degraded` | `all` |
|---|---|---|---|---|
| answers, a better one took its place | kept | kept | kept | reset |
| lost its speed, or is severely unstable (at least 2 of its last 6 checks failed or took half the timeout or more) and a node that is not unstable replaced it | kept | kept | TCP and QUIC reset | reset |
| fails a service check (internal, `svc`) | kept | TCP and QUIC reset | TCP and QUIC reset | reset |
| does not answer | kept | reset | reset | reset |
| left the list | kept | kept | kept | reset |

### Idle pause

`--idle-timeout S` (0 to 86400, 0 or at least `--interval`; default
max(1800, `--interval`) in latency mode, 0 = off in order mode): after S
seconds with no traffic through the tunnel, while no active node is failing,
all checks and speed measurements stop, and so do `check` events. The first
traffic resumes them: if the pause lasted longer than one `--interval`,
every slot and a latency round are checked at once; otherwise each check comes
at its usual time.

### Showing a ping

Keep the last `check` with `"ok":true` per `index` and the time it arrived;
show its `first_byte_ms`, and its age. When it is -1 (TrustTunnel in order
mode) keep the last value you had, or show `handshake_ms` labelled as such. In
order mode only active nodes and nodes tried for a slot have a number. In latency mode every candidate gets one
about once per interval; during an idle pause the numbers age. The score and
the tiers are not reported.

## Selection by download speed

`--bw-url URL` ranks nodes by measured download speed on top of latency. It
needs latency mode and turns it on; with `--select order` it is refused (exit
2), and so is any other `--bw-*` option without it.

| Option | Range | Default | Meaning |
|---|---|---|---|
| `--bw-url URL` | `http://` or `https://` | | what is downloaded through each node |
| `--bw-strategy M` | `throughput`, `qualify` | `throughput` | rank by speed, or only pass or fail a floor |
| `--bw-min-mbps N` | 0 to 10000 | 0 (off) in throughput, 50 in qualify (at least 1) | the floor in Mbit/s |
| `--bw-speed-tolerance P` | 1 to 100 | 20 | throughput: the corridor below the best, in percent |
| `--bw-interval S` | 300 to 86400 | 21600 | the shortest time between two full sweeps |
| `--bw-timeout S` | 1 to 60 | 10 | one download's timeout |
| `--bw-sample-mib M` | 1 to 256 | 8 | MiB one sample downloads |
| `--bw-confirmations N` | 1 to 5 | 2 | samples in a row an active node must prove slow before the result counts; one sample decides for any other node |
| `--bw-adaptive` | | off | recheck the active nodes and replace one that got slow |
| `--bw-selected-interval S` | 60 to `--bw-interval` | 600, or `--bw-interval` if smaller | how often `--bw-adaptive` rechecks |
| `--bw-budget-mib M` | 8 to 16384, at least the sample | 256 | MiB all samples may read per UTC day |
| `--bw-mem FILE` | | none | where results and the day's spending are kept |
| `--bw-uplink NAME` | | `--bind-dev`, else `--mark`, else empty | the uplink the results belong to; results of another uplink are not used |

**A sample** is a `GET` of `--bw-url` with `Range: bytes=0-(S−1)`, S the
sample size, through one node; 200 and 206 are accepted. The clock starts at
the first body byte, so the dial and the handshakes are not timed; it stops at
S bytes of body, at the end of the body, or at the timeout. At least 1 MiB of
body must arrive to count. The sample is incomplete when the bytes read
(headers and chunk framing included) pass S + S/64 + 24 KiB while the body is
still short of its end. So over chunked encoding small chunks fail it: each
chunk costs its size line and two CRLFs beyond its body, and when that framing
adds up to more than about S/64 + 24 KiB the sample fails. Every byte read is
charged to the day's budget. HTTP 429 keeps the node's earlier result (speed,
time and `admitted`), marks it `bw_limited`, and the node ranks by that kept
result.

**When samples run.** With `--bw-mem`, one tunnel at a time samples, through
`bw.lock` in the file's directory (waiting costs no traffic). The budget allows
K = budget / sample samples a day (integer division); sweeps may use K − K/4
and K/4 is kept for rechecks. A full sweep of the reachable nodes runs at start
and then every max(`--bw-interval`, 24 h × reachable / (K − K/4)), so with many
nodes the sweeps thin out instead of overspending. A result lives two sweeps.
With `--bw-adaptive` the active nodes that are up are rechecked every
max(`--bw-selected-interval`, 24 h × up / (K/4)); with K below 4 there are no
rechecks. An active node proved slow `--bw-confirmations` times in a row starts
a `recovery` run over the others. A result that is worse than a fresh stored
one (failed or slower) is dropped when user traffic through the tunnel during
the sample passed 1/8 of the sample's body (at least 1/8 of 1 MiB), or when the
network changed meanwhile; its bytes still count. Latency checks that
overlap a download are not recorded when they pass. The day rolls over at UTC
midnight, or after 24 h of uptime. Before each sample its cost is written to
`--bw-mem`; when that write fails, no sample runs for 10 minutes. Without
`--bw-mem` nothing is kept across restarts and the turn lock is not used.

**Ranking.** Speed sits above latency and below the service-check fit. The
tiers, best first:

1. The corridor. Throughput: every fresh, admitted result at or above
   best / (1 + P/100), P being `--bw-speed-tolerance`; qualify: every fresh,
   admitted result. Inside it latency decides.
2. Throughput only: nodes with a successful result outside the corridor
   (slower, or under `--bw-min-mbps`, a kept rate-limited one included), and
   ones without a fresh result, by speed, fastest first; a node without a fresh result counts
   at the corridor's floor. Latency only breaks ties.
3. Failed nodes, and in qualify mode nodes not admitted, by latency.
4. Unstable nodes (when a stable node is reachable) and unreachable ones,
   together, by latency.

When nothing is admitted, qualify mode ranks by latency alone, and throughput
mode builds the corridor from every fresh successful result instead. Until the first full sweep ends, throughput mode
without `--bw-min-mbps` ranks by latency alone.

The exact caps (kept results, file writes, the load threshold) are in
`docs/limits.md`.

**Limits.** It costs real traffic: by default up to 256 MiB per tunnel per
day, plus the dials. It measures one download from one URL through each node at
one moment: not upload, not latency under load, not other destinations, not
the node's behaviour while the tunnel is busy. Nodes take turns: one sample at
a time per process, and with `--bw-mem` one at a time across tunnels sharing
its directory.

## Exit codes and signals

| Code | When |
|---|---|
| 0 | stopped by `SIGINT`, `SIGTERM` or `SIGHUP` |
| 1 | no node answered or resolved at start with `--no-retry`; the first node's UUID does not parse; the device cannot be created; the parent is PID 1; the tunnel stopped carrying traffic |
| 2 | a bad command line, or no usable node in the first list |

On `SIGINT`, `SIGTERM` or `SIGHUP` tunvless removes the server host routes it
added and exits; the kernel removes the device and every route into it.
`SIGHUP` does not reload anything. `SIGPIPE` is ignored.

## Limits

| What | Limit | Past it |
|---|---|---|
| active nodes (`-A`) | 8 | exit 2 |
| one node list or `nodes` command | 4 MiB of lines | later lines are `refused` `too_long` |
| `refused` events per list | 4096 | not sent; the ack's count stays exact |
| node numbers per process | 1 048 576 | `refused` `no_room` |
| resolved host names per process | 1024 | `pins_full`, the nodes are left out |
| inbounds | 16 | `refused` `limit` |
| `inbounds` lines | 4096 | `refused` `too_long` |
| `--check-url` | 8 | exit 2 |
| event line | 1024 bytes with the newline | the line is not sent |

## A minimal client

```python
import json, subprocess

LINK = "vless://00000000-0000-0000-0000-000000000000@192.0.2.10:443?security=reality&sni=example.com&pbk=...&sid=...&type=tcp#node-a"

p = subprocess.Popen(
    ["tunvless", "--control", "-d", "tv0", "--route", "198.51.100.0/24"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
p.stdin.write((LINK + "\n\n").encode())

for raw in p.stdout:
    ev = json.loads(raw.decode("utf-8", "replace"))
    t = ev.get("type")
    if t == "ready":
        if ev["proto"] != 1:
            p.terminate()
            raise SystemExit("unknown control protocol %d" % ev["proto"])
        print("up on", ev["dev"])
    elif t == "check" and not ev["ok"]:
        print("node", ev["index"], "failed:", ev["code"])
    elif t == "active":
        print("active:", ev["nodes"])
    elif t == "refused":
        print("line", ev["line"], "refused:", ev["code"])
```

Run it as root (or in `unshare -Urn` to try it); replace the list later by
writing `nodes\n<link>\n<link>\n\n` to `p.stdin`, and stop with
`p.terminate()`.
