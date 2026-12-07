# Localport Wire Protocol

Binary control protocol between the agent and an edge server. The same framed
messages ride over one of two TLS 1.3 carriers, both terminating on the edge
HTTPS port (`:443`) and selected by ALPN after a single TLS handshake:

- **`localport-raw/1`** carries the framed bytes directly inside the TLS stream.
  Lowest overhead. The agent tries it first.
- **`localport-ws/1`** wraps the framed bytes in binary WebSocket frames
  (HTTP/1.1 upgrade at `/v1/control`). Traverses DPI and HTTPS-inspecting
  proxies.

The **multiplexed data plane** is not a third ALPN. The agent opens a second
connection over whichever carrier above the control connection already
established, sends a `MuxBind` frame as its first message, and from there the
connection speaks HTTP/2: the edge opens one stream per inbound visitor
connection instead of asking the agent to dial back. Because it reuses the
working carrier, it passes the same firewalls the tunnel does. An edge that
does not accept the bind, or `--no-mux`, leaves the tunnel working over
dial-back. This connection is the port mux. A device with a session capability
opens a second one, the session mux, for browser and CLI sessions (see
[Session mux](#session-mux)).

Each tunnel in a config file and each device enrolled on the machine opens its
own control connection and its own port mux, bound to its own session; a
device's session mux binds to the same session.

The agent connects with SNI `connect.<edge-domain>`; the edge routes that SNI to
its agent handler and all other SNIs to tunnel traffic. The wire format below is
identical on either carrier.

## Frame format

```
[length:4 big-endian uint32][type:1 byte][payload:N bytes JSON]
```

- `length` covers the type byte plus the payload (`length = 1 + len(payload)`).
- `type` is a single `MessageType` byte (see the table below).
- `payload` is JSON-encoded. A frame with no body has `length=1`.
- Maximum frame size is **1 MiB**.
- The first frame on a connection (`Register`, `MuxBind` or `ConnectionReady`)
  must be at most **16 KiB**. A larger first frame closes the connection.

## Message types

| Name            | ID  | Direction | Purpose                          |
| --------------- | --- | --------- | -------------------------------- |
| Register        | 1   | C → E     | Authenticate and attach a tunnel |
| RegisterAck     | 2   | E → C     | Registration result              |
| NewConnection   | 3   | E → C     | Open a data channel              |
| ConnectionReady | 4   | C → E     | Data channel handshake complete  |
| Heartbeat       | 5   | both      | 30s keepalive                    |
| HeartbeatAck    | 6   | both      | Reply to Heartbeat               |
| SetActive       | 7   | E → C     | Active-role update               |
| Shutdown        | 8   | both      | Graceful disconnect              |
| Error           | 9   | E → C     | Server-side error                |
| Redirect        | 10  | E → C     | Reconnect to a different edge    |
| MuxBind         | 11  | C → E     | Attach a multiplexed data conn   |
| MuxBindAck      | 12  | E → C     | Mux bind result                  |
| PortsUpdate     | 13  | E → C     | A device's new allowed ports     |
| PortsAck        | 14  | C → E     | The port version now served      |
| DeviceReport    | 15  | C → E     | A device's changed self-report   |

## Payloads

### Register (1)

```json
{
  "token": "tok_xxx",
  "kind": "tunnel",
  "protocol": "http",
  "client_name": "hostname",
  "timestamp": 1711357200,
  "nonce": "hex32",
  "subdomain": "optional",
  "agent_version": "1.4.2",
  "agent_os": "darwin/arm64",
  "resume_session_id": "optional",
  "allowed_ports": [{ "from": 502, "to": 502 }, { "from": 8000, "to": 8100 }]
}
```

`kind` is `tunnel` or `device`; absent reads as `tunnel`. A **tunnel** publishes
one local service, authenticates with `token` and names its `protocol` (`http`,
`tcp`, `tls`). Sending the wrong kind for the token is refused with `PR009`. A
**device** sends no token and no protocol, and serves the ports the dashboard
allows on it. It authenticates with its device certificate, presented as the
TLS client certificate of the connection (see
[Device registration](#device-registration)); a device Register on a
connection without one is refused.

A device also reports what its local config enables. The agent enforces it;
the control plane also issues no session certificate for a kind whose
capability or desktop protocol is not reported:

```json
{ "capabilities": ["terminal", "files", "desktop"], "logins": ["pi"], "desktop": ["rdp", "vnc"] }
```

`capabilities` lists any of `terminal`, `files`, `desktop` and `forwarding`
(SSH port forwarding, which requires `terminal`).

A device also reports how it starts sessions. These fields are display only:
the control plane shows them and decides nothing on them.

- `session_auth`: the session launcher's answer to its probe. `pam` or
  `no_pam` on Linux and macOS; `s4u`, or `s4u_domain_unreachable` when a
  domain-joined Windows device found no domain controller. Absent when the
  launcher did not answer or, on Windows, could not tell.
- `session_account`: `true` when the device config runs its sessions as the
  session account (`session_account` in `agent.yaml`); `logins` then names
  that account only.
- `allow_root_login`: `true` when the device config allows sessions to log in
  as root (uid 0) or, on Windows, as a member of BUILTIN\Administrators
  (`allow_root_login` in `agent.yaml`). The agent enforces it; absent when
  false.
- `full_disk_access`: macOS only. `granted` or `denied` when the session
  launcher holds or lacks Full Disk Access, `unknown` when its check was
  inconclusive. It is the agent's latest launcher reading (start-up probe,
  reload probe, or the reading on a session response); a change while
  connected is sent as [DeviceReport](#devicereport-15).

`allowed_ports` is a device's optional port ceiling (`--allow-ports`): up to 64
inclusive ranges of ports 1 to 65535. Absent means no ceiling. The edge refuses
a stream to an open port outside it and logs `blocked_by_device`; the agent
refuses it as well. A tunnel that sends `allowed_ports` is refused.

A registering client asserts nothing that access depends on. A device's name
and address come from its certificate, never from `client_name`. Whether it may
be reached is decided server-side.

The agent sends no client id. The edge mints one per session and returns it in
`RegisterAck.client_id`.

`agent_version` and `agent_os` describe the binary, not the client. Both are
self-asserted and optional, shown for support; no access decision depends on
them.
`agent_version` is the build's version string; `agent_os` is `GOOS/GOARCH`.

`resume_session_id` echoes the `session_id` from this tunnel's previous
`RegisterAck`. When it matches a live session on the edge, that stale session is
replaced in place, so a reconnect after a network drop is instant on every
tunnel kind. It is held in memory only (empty on first connect and after an
agent restart). On single tunnels a valid registration without a resume match
still replaces the sole existing client (newest-wins); fanout/fleet tunnels
never replace without a resume match.

### RegisterAck (2)

```json
{
  "success": true,
  "tunnel_id": "tun_xxx",
  "tunnel_name": "my-api",
  "region": "eu",
  "region_name": "Europe",
  "public_url": "https://foo.eu.localport.dev",
  "urls": [
    "https://foo.eu.localport.dev",
    "http://foo.eu.localport.dev"
  ],
  "subdomain": "foo",
  "port": 0,
  "mode": "fanout",
  "protocol": "http",
  "error": "",
  "error_code": "",
  "retryable": null,
  "retry_after": 0,
  "limit_type": "",
  "session_id": "hex32",
  "client_id": "cl_<32 hex>",
  "revoked_ticket_kids": ["<kid>"]
}
```

`revoked_ticket_kids` is sent to devices only and omitted when empty: ids of
session CA keys the edge saw revoked. The agent acts on it only in a
successful ack and treats it as a hint, since the edge relays and is not the key
authority: a named kid the device holds is refused in memory, and the device
fetches its key set from the control plane at the earliest time the fetch floor
allows (see "Device enrolment and rollover"). That set settles the hint: a kid
it lists is trusted again, one it omits is gone. A hint that no set settles
lapses after 15 minutes; at most 64 are held. Nothing from this field is written
to disk.

`region_name` is the server-supplied display name for the region; when empty
the agent falls back to a built-in mapping, then the uppercased slug.

`client_id` is the id the edge minted for this session, shown in the
dashboard and the edge's logs. A reconnect that resumes (see below) keeps it; any other
registration gets a new one. It is not a secret and grants nothing.

`session_id` is an edge-minted secret for this session; present it as
`resume_session_id` on the next `Register` for this tunnel to reclaim the
slot immediately on reconnect. A session replaced this way receives a
non-retryable `Shutdown` with code `TU012`, so two agents sharing one token
cannot kick each other in a loop (the replaced one stops).

A refused `Register` does not affect the live session. A takeover by a
different registration (not a resume) stops the replaced agent.

### PortsUpdate (13) / PortsAck (14)

A device's allowed ports are set in the dashboard. The list arrives in
`RegisterAck` and is replaced by `PortsUpdate`:

```json
{ "version": 41, "ports": [{ "port": 502, "protocol": "tcp" }, { "port": 80, "protocol": "http" }] }
```

`version` orders the list within a session. A `PortsUpdate` is applied only
when its version is higher than the current one, and every update is answered
with the version served. The list in a `RegisterAck` replaces the list and
version unconditionally, and connections to ports it drops are closed.

```json
{ "version": 41 }
```

A removed port stops being served the moment the edge applies the update, and
its live streams are closed at both ends. The edge closes them, and the agent
closes the local sockets it holds for that port when it applies the update. An
added port is accepted by the edge only after this acknowledgement, since
control frames and data streams travel on different connections.

A port the dashboard allows outside the device's `allowed_ports` stays in the
list and is refused: the dashboard shows it as blocked by the device.

### DeviceReport (15)

A device sends it on its control connection when the session launcher's Full
Disk Access reading differs from the last value that connection reported (in
its Register or an earlier report): once per change, in order, each with the
latest value. A reconnect's Register carries the latest value.

```json
{ "full_disk_access": "granted" }
```

Display only, like the Register field. The edge accepts it on a device
connection only, validates it as it validates the Register field, ignores an
unchanged or invalid value, and carries a change to the control plane with
its next fleet sync.

`protocol` is `tcp` (opaque bytes) or `http` (requests are parsed for this
agent's own request view and for the status counters in the access log).

### NewConnection (3)

```json
{
  "connection_id": "conn_xxx",
  "remote_addr": "203.0.113.7:54321",
  "target_port": 502,
  "target_protocol": "tcp",
  "consumer": "user:0mkppnsc7lsdcv"
}
```

`remote_addr` is the L4 peer (host:port) of the inbound connection as seen by
the edge. Agents surface it as the originating address in their live-connections
view.

The last three are set for a device: which of its ports to dial, how to treat
the stream, and which identity asked. `consumer` is display text for this
agent's own output and is never forwarded to the local service.

A device checks the port against its own list and dials the target before it
sends `ConnectionReady`, which carries the result.

### ConnectionReady (4)

```json
{ "connection_id": "conn_xxx", "status": 200 }
```

`status` is the agent's verdict. Absent or `0` reads as `200`. The agent answers
`403` for a port it does not serve and `502` when the local target could not be
dialled; the edge passes both to the visitor or consumer.

### Heartbeat / HeartbeatAck (5, 6)

```json
{ "timestamp": 1711357200 }
```

Both sides send a heartbeat every 30 s on the control connection and ack the
peer's. Each side treats a control connection with no inbound frame for 75 s
(two missed heartbeats plus margin) as dead, so a dropped link (wifi loss,
sleep, NAT rebind) is detected within 75 s even though the socket never errors.

### SetActive (7)

```json
{ "active": true }
```

Marks the primary client of a fanout tunnel. The edge does the routing; the
agent takes no action.

### Shutdown (8)

```json
{
  "reason": "bandwidth limit exceeded",
  "code": "BL007",
  "retryable": false,
  "retry_after": 60,
  "limit_type": "bandwidth"
}
```

`retry_after` (seconds, omitted when 0, on `RegisterAck` and `Shutdown`) marks
a refusal the control plane can lift without any action on the device: `SE040`
(disconnected by an admin), `BL005` and `BL010` (plan limit or feature),
`BL007` (bandwidth for the cycle), `BL011` (payment due), `BL012` (plan
paused), `SE019` (fleet device limit), `RS002` (resource limit) and `SE001`
(IP not allowed), each with 60. A device tunnel that gets one stays in its
retry loop and never parks: it waits `retry_after` (capped at 5 min) plus a
uniformly random time in `[0, backoff)`, the backoff starting at 30 s and
doubling for each consecutive refusal up to 5 min. `retry_after` is a minimum
wait, as HTTP `Retry-After` is. An interactive tunnel prints the
refusal and exits. A device refused for good without `retry_after` stops
(parks) until `localport up`, a reload or a restart; `SE018` and `SE041` mark
it removed (below).

`limit_type` values:

| Value                | Meaning                                          | Retryable |
| -------------------- | ------------------------------------------------ | --------- |
| `""`                 | Unspecified; fall back to the `code` field       | depends   |
| `bandwidth`          | Team hit its monthly bandwidth cap               | no        |
| `client_connections` | A fanout tunnel reached its plan's client limit         | yes at registration, no when a session is closed for it |
| `no_plan`            | Team has no active paid or trialing subscription | no        |
| `payment_due_paused` | Team holds a plan, payment is overdue, and its grace window has elapsed | no |
| `plan_paused`        | Team's subscription is paused; it resumes from the billing page | no |
| `blocked`            | Access blocked for this tunnel or team           | no        |

`payment_due_paused`, `plan_paused` and `no_plan` are terminal for a tunnel.
The first asks the team to pay an overdue invoice, the second to resume its
paused plan, the third to subscribe. The agent uses `limit_type` only to pick
the hint it appends to `reason`. Whether it reconnects is decided by
`retryable`, except that a device tunnel keeps retrying a refusal that
carries `retry_after` (below).

A Shutdown with `code` `SE040` (an admin disconnected the device, `retryable`
true) is a drain: the edge keeps the connection, its session streams and the
session mux open, and admits no new session, stream or consumer, so the device
can end its sessions and deliver their recordings. The edge closes the
connection when the agent does, or after 5 minutes. The device keeps reading
the control connection while it drains and answers its heartbeats: a close
with another code during the drain (a removal, teardown or revocation) sends
its own Shutdown, and a non-retryable one ends the drain at once and is
applied as below. A device whose control writes have stalled (its session
loops do not end within 5 seconds) drains without reading, and a Shutdown
sent meanwhile is read at its next attempt. Every registration, renewal and
key fetch is refused `SE040` until an admin reconnects the device.

A Shutdown or refusal with `SE018` (the device was removed or its fleet
deleted) or `SE041` (its certificate was revoked because the device was
removed or enrolled again) marks the device removed. The device stops the
tunnel, ends its sessions and its renewal and key refresh loops, and publishes
the state `removed` with the code; it deletes nothing: the key, the
certificates, a pending renewal and the sealed recordings stay. It retries its
registration on a hibernation backoff, 5 minutes doubling to 1 hour, each
delay drawn from its upper quarter, and serves again once a registration
succeeds; a removal after a successful registration starts the backoff again
at 5 minutes. A reload, `localport up` or a restart retries at once. A renewal
or key fetch refused the same way does the same. Only `localport identity
remove`, `localport service uninstall --purge` or a new enrolment of the
device replace or delete its credential.

### Error (9)

```json
{ "code": "PR001", "message": "invalid protocol" }
```

### Redirect (10)

```json
{
  "edge_addr": "e1.eu.localport.dev",
  "edge_id": "edge-eu-1",
  "reason": "rebalance"
}
```

`edge_addr` is a per-edge hostname (served by the platform's own NS); port defaults to 443 when omitted. The
agent dials the new address verbatim and derives the SNI from the target's
zone (see [Redirect](#redirect) below).

### MuxBind (11) / MuxBindAck (12)

```json
{
  "token": "<tunnel token>",
  "session_id": "<session_id from RegisterAck>",
  "timestamp": 1735689600,
  "nonce": "<32 hex chars>",
  "purpose": "session"
}
```

`purpose` is omitted for the port mux described here. `"session"` binds a
device's session mux instead (see [Session mux](#session-mux)).

Sent as the first frame on a second connection to the edge, over the same
carrier the control connection used (raw or WebSocket). There is no dedicated
ALPN, and the frame type identifies the connection as a mux. It attaches that
connection to a session already registered on the control connection. On the
port mux the edge then opens one HTTP/2 stream per inbound visitor connection
instead of asking the agent to dial back.

The bind is authenticated on its own, because it is dialed separately from the
control connection:

- `timestamp` and `nonce` share Register's replay window, so neither frame can
  be replayed as the other.
- `token` proves which tunnel. A device sends none: the mux connection presents
  the client certificate its control session registered with, and the edge
  requires the same leaf.
- `session_id` names which live client the streams belong to, compared in
  constant time.

All three are required (for a device, the certificate stands for `token`). The
token identifies a tenant but not which of its clients; the session id on its
own is a bearer credential.

A bind never takes over a session, never mints a new one and never registers a
tunnel. It attaches to a live session or is refused. Refusals are rate limited
like failed registrations and carry only a generic reason, so the frame cannot
be used to probe tokens or session ids.

```json
{ "success": false, "error": "...", "code": "..." }
```

A refused port mux bind is not fatal. The agent keeps serving over dial-back,
which is also what happens when the connection later dies; a port mux that
bound once is retried. A session mux bind that fails is always retried with
backoff (see [Session mux](#session-mux)). `--no-mux` skips both.

Port mux streams carry opaque bytes, as a dialed-back connection does, so the
same mechanism serves http, tcp and tls tunnels, and both the primary and the
secondaries of a fanout tunnel. The visitor's address travels in the
`Localport-Visitor-Addr` header on each stream.

The edge decides per inbound connection: a stream when the agent has a live
port mux with room for one more stream, a `NewConnection` dial-back
otherwise. The edge holds at most 64 open streams per port mux, whatever
`SETTINGS_MAX_CONCURRENT_STREAMS` the agent advertises.

The agent's port mux server advertises `SETTINGS_MAX_FRAME_SIZE` 16384, the
HTTP/2 minimum. The edge keeps a request-body buffer of that size for every
open stream, so a larger value raises the edge's memory per stream.

## Lifecycle

```
Agent                              Edge
  |---- TCP/TLS connect ---------->|
  |---- Register ----------------->|
  |<--- RegisterAck (or Redirect)--|
  |                                |
  |---- MuxBind (2nd connection) ->|
  |<--- MuxBindAck ----------------|
  |<--- HTTP/2 stream per visitor -|
  |                                |
  |---- Heartbeat (every 30s) ---->|
  |<--- HeartbeatAck --------------|
  |                                |
  |<--- NewConnection -------------|   (without a mux)
  |---- [new socket dial] -------->|
  |---- ConnectionReady ---------->|
  |<==== bidirectional data =====>|
  |                                |
  |<--- Shutdown ------------------|   (or initiated by the agent)
  |---- close --------------------->|
```

A dial-back data connection rides its own freshly dialed socket; only the
initial control frame on that socket carries the matching `connection_id`.

## Error codes

The `error_code` (in `RegisterAck`) and `code` (in `Shutdown` / `Error`) fields
carry an **opaque, server-defined token**. The agent does not interpret it and
must not build behavior on specific values. It is surfaced verbatim so a user
can read it back to support. In the TUI it appears as a bottom-right border
capsule (`└────[ AT001 ]─┘`), and in `--noui` mode it is appended to the log
line as `[AT001]`. The set of codes and their internal meaning is private to
the server.

The human-readable explanation is the sanitized `error` / `reason` / `message`
string the edge supplies, together with the structured `retryable` and
`limit_type` fields. Messages never reveal server internals. Infrastructure
problems are reported as `"service temporarily unavailable"`.

Public message families an agent may surface:

| Situation                 | Example message                                | Retryable |
| ------------------------- | ---------------------------------------------- | --------- |
| Service unavailable       | service temporarily unavailable                | yes       |
| Invalid token             | authentication token is invalid                | no        |
| Invalid certificate       | client certificate is invalid                  | no        |
| Certificate required      | this tunnel requires a client certificate      | no        |
| Access denied             | access denied                                  | no        |
| Rate limited              | too many connection attempts, retry shortly    | yes       |
| Bandwidth limit           | bandwidth limit reached for this billing cycle | no        |
| Plan limit                | plan limit reached, upgrade to continue        | no        |
| Payment overdue           | payment is overdue, update your payment method | no        |
| Resource limit            | resource limit reached                         | no        |
| Client limit              | this tunnel has reached the number of clients its plan allows | no |
| Tunnel terminated/deleted | tunnel terminated by an administrator          | no        |
| Session replaced          | replaced by a newer session for this tunnel    | no        |
| Unknown fleet device      | this device is not on the fleet: create it ... | no        |
| Device limit              | your team has reached the number of devices its plan allows | no |
| Duplicate device name     | another device on this tunnel is using this... | **yes**   |
| Token kind mismatch       | invalid token usage                            | no        |
| Fleet token (`SE030`)     | Fleet tokens are retired. Create the device ... | no       |
| Device certificate (`SE031`) | device certificate refused: enrol the device again ... | no |
| Certificate revoked (`SE041`) | this device's certificate is revoked: enrol the device again ... | no |
| Disconnected by an admin (`SE040`) | device disconnected by an admin; it reconnects when an admin reconnects it | **yes** |
| Protocol / clock          | protocol error, update the agent ...           | no        |

**Device limit** counts the devices a team has registered across all of its
fleets. A device that is already registered is never refused by it.

**Client limit** applies to one fanout tunnel. A tunnel or device that the
service has no room for right now is reported as service unavailable and is
retried.

**Unknown fleet device** is non-retryable. Waiting cannot change the answer, and
the message says what to do. It is also the answer for a removed device and for
a device whose fleet was deleted (its team's CA still signed it).

**Disconnected by an admin** and **Certificate revoked** name the state of the
device itself, so the edge and the control plane give them only to a caller that
proved it holds the device key; anyone else gets the ordinary refusal.

**Duplicate device name** is retryable. A fleet agent that restarts loses its
resume id and collides with its own stale session until the edge clears it. Two
devices that share a name keep failing with the same message.

Certificate failures on a consumer connection surface at the TLS
handshake layer, not as control-plane frames. A consumer either presents an
acceptable client certificate or the connection is refused.

### Retry policy

1. The `retryable` field on `RegisterAck` / `Shutdown` is authoritative, except
   that a device tunnel acts on `retry_after` first (see Shutdown).
2. When `retryable` is unset, the agent retries a `Shutdown` and gives up on
   a failed `RegisterAck`.
3. Unknown / opaque codes never change behavior; the agent relies on
   `retryable` and `limit_type` only.
4. Backoff is exponential (1.5×), capped at 30 s, plus up to 25 % jitter. It
   starts over only after a registered control session stayed up 30 s, so a
   session the edge accepts and drops at once is retried at a growing backoff.
   The per-transport dial budget also escalates with consecutive failures (2 s
   doubling to 16 s) so high-latency links (2G, satellite) can complete the TLS
   handshake; an explicit dial-timeout setting is used verbatim.
5. Dead-link detection is symmetric. The agent treats a control connection
   with no inbound frame for 75 s (the edge heartbeats every 30 s) as dead
   and reconnects, even when the socket never returns an error.
   A detected host network change (interface or address churn) additionally
   fires an immediate probe heartbeat; if nothing arrives within 5 s of the
   probe the session reconnects, so a connection orphaned by a network
   switch recovers in seconds. TCP connections cannot survive an address
   change, so in-flight proxied connections on the old network close and
   visitors retry over the re-established tunnel.
   Wake from sleep is detected the same way via a wall-clock jump check
   (10 s cadence). After sleep the socket is presumed stale even when the
   address set is unchanged, so the wake fires the same probe.
6. When a previously assigned edge address keeps failing for 90 s, the
   agent falls back to the originally configured connect host, which
   resolves to healthy edges only. A routine edge restart finishes inside
   that window and restores the session (and any assigned port) on the same
   edge; a permanently lost edge costs at most that window before the tunnel
   returns on a replacement edge.

### Finding an edge

The agent dials `connect.<region>.localport.dev` (TTL 60 s). The name resolves
to any edge in the region, which may answer with a `Redirect`.

After a successful `Register` the agent reconnects to the same edge. After 90 s
of failures it returns to the connect host.

When resolving a host fails (timeout, SERVFAIL, unreachable nameserver), the
agent dials the IP of its last connection to that host that completed TLS.

- A name that resolves is always dialed as resolved.
- NXDOMAIN is final and never falls back.
- TLS still verifies the certificate against the hostname, so a stale IP fails
  the handshake.
- The table is per process and empty until the first successful connection.

### Redirect

The edge may answer a `Register` with a `Redirect` pointing at another edge,
a per-edge hostname like `e1.eu.localport.dev` (tunnels are pinned to one edge
inside a shared region zone). The agent follows up to 5 hops before giving up,
and only to hosts under the platform base domain.

SNI is derived per dial from the address being dialed. The original connect
host is used verbatim; a redirect target (`e1.eu.localport.dev`) gets the
target zone's connect host, i.e. the target's first label replaced with the
configured connect label (`connect.eu.localport.dev`). Post-redirect
reconnects and data dial-backs present the same derived SNI. Reasons:

1. The edge demuxes agent traffic by SNI: only `connect.<region-zone>` reaches
   the agent handler; any other SNI is treated as tunnel traffic. A
   cross-region redirect therefore needs the target zone's connect host, not
   the original one (which the target edge would treat as unknown tunnel
   traffic and close).
2. The edge serves the region-zone wildcard cert (`*.<region-zone>`), which
   covers `connect.<region-zone>` but not `connect.<per-edge-hostname>` (two
   labels deep), so the derived SNI must sit one label under the target
   zone. The dial address itself stays the per-edge hostname, which resolves
   directly to the pinned edge.

## Data streams on the port mux

A stream stands in for one inbound connection. The edge sets these headers; the
bytes a consumer sends are the stream body and can never reach them.

| Header                      | Meaning                                  |
| --------------------------- | ---------------------------------------- |
| `Localport-Visitor-Addr`    | L4 peer of the inbound connection         |
| `Localport-Target-Port`     | device port to dial                       |
| `Localport-Target-Protocol` | `tcp` or `http`                           |
| `Localport-Consumer`        | identity that opened the stream           |

The last three are set for a device only. A stream naming a port the device does
not serve is answered `403` before anything is dialled; a target that cannot be
reached is `502`.

## Session mux

Browser and CLI sessions (terminal, files, desktop) never use the port mux. A
device whose local config enables `terminal`, `files` or `desktop` opens a
second mux per control session, the session mux; `--no-mux` agents and host
tunnels open none, and the edge then refuses sessions with the retryable end
reason `no_session_mux`. Dial-back never carries a session. A second agent
process on the same device identity cannot hold its `.sessions.lock` (see
[Agent state](#agent-state)) and opens no session mux
either.

Bind: a new connection over the control connection's carrier, first frame
`MuxBind` with `purpose: "session"`, authenticated as any `MuxBind`.

After `MuxBindAck`, roles reverse relative to the port mux: the edge is the
HTTP/2 server and the agent the client, with prior knowledge (no ALPN). The
agent advertises `SETTINGS_MAX_FRAME_SIZE` 16 KiB and an initial stream window
of 128 KiB, and raises the connection window by 22 x 128 KiB. It pings a silent
connection every 30 s, closes it when a ping goes unanswered for 15 s, and
closes it when a write makes no progress for 15 s. It bounds each response's
header list to 4416 bytes as HTTP/2 counts it (name, value and 32 bytes per
field: 4 KiB plus Go's allowance for 10 fields) and advertises that as
`SETTINGS_MAX_HEADER_LIST_SIZE`. It sends `User-Agent: localport-agent` and
asks for no compression. The edge allows 22 concurrent streams: the accept
stream, 16 session streams, 2 recording segment requests, 1 recording open, 1
recording complete or failed open (see
[Session recording](#session-recording)), and 1 clipboard notice batch (see
[Clipboard notices](#clipboard-notices)). The edge refuses a
17th session on one mux with the end reason `agent_closed`. The agent closes
(resets), unread, a session stream that arrives while 16 others wait for
their handshake decision (a session slot taken, a resume's handle claimed, or a
refusal).

Accept stream: the agent's first request is `POST /v1/session-accept` with no
body (`END_STREAM` on its headers). The edge answers `200` and holds the
response open for the life of the mux. Each session is one notice on it:

| Bytes | Meaning                                                        |
| ----- | -------------------------------------------------------------- |
| 4     | `uint32` big-endian length of the rest, 25 to 89               |
| 16    | session id: the bytes of the stream's session UUID, which each recording of a channel opened while the stream carries the connection names |
| 8     | `uint64` big-endian serial of the SSH user certificate the edge admitted |
| 1     | address length, 0 to 64                                        |
| n     | the client's address as the edge saw it, ASCII `ip:port` (`[ipv6]:port` for IPv6): an IP literal without a zone and a port from 1 to 65535; absent when the length is 0 |

A notice outside this layout (a length outside 25 to 89, an address length
that disagrees with it, an address that is not `ip:port`), or the accept
stream ending, ends the mux. The agent gives the address to every helper the
stream's connection starts (PAM `PAM_RHOST`, `SSH_CLIENT`, `SSH_CONNECTION`,
utmp host); a resume's notice replaces it for the helpers started after the
resume. Root checks only the address's form: the agent and the edge supply it,
so PAM rules on `PAM_RHOST` (`pam_access` origins) are advisory against a
compromised agent or edge. The rest of a helper start is bound to its
admission: root refuses `not_admitted` a start that names another device
than the one whose key admitted the connection, another login, a kind the
certificate's kind does not serve, a forward server without a forwarding
extension, or SFTP directions beyond the certificate's `files@localport.io`.

Session stream: for every notice the agent opens `POST /v1/session` with header
`Localport-Session-Id: <32 lowercase hex chars>` (the id from the notice), so
every refusal travels on the stream itself. At most 16 opens wait for their
response headers at once: with 16 in flight the agent reads one more notice,
whose open waits for a slot, and reads no further notice until an open ends. It
resets an open whose headers do not arrive within 30 s. The request body is
agent-to-edge bytes and the response body edge-to-agent bytes. The edge answers
`404` to an id it is not waiting for on this mux. On `200` the stream carries
the resume prelude, then frames that carry one SSH connection (RFC 4253)
between the client (browser or `ssh-proxy`, relayed unparsed by the edge) and
the agent's SSH server (see [Resumable connections](#resumable-connections)).
A first connect starts a connection; a resume moves a detached one onto the
stream:

1. Server identity: version `SSH-2.0-localport`; host key the device key of the
   last acknowledged registration (`ecdsa-sha2-nistp256`), the key whose SPKI
   SHA-256 the certificate's device option names and the mint response hands
   the client. Key exchange `mlkem768x25519-sha256`, then `curve25519-sha256`;
   ciphers `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`,
   `aes128-gcm@openssh.com`; MACs `hmac-sha2-256-etm@openssh.com`,
   `hmac-sha2-512-etm@openssh.com`. The prelude must finish within 10 s of
   the stream's start, and the handshake and userauth within 10 s of the
   connection's start, apart from a keyboard-interactive prompt, which has
   5 minutes of its own.
2. Userauth: `publickey`, at most 3 attempts, bound to the admitted
   certificate, the one the first connect's prelude admitted. The client proves
   possession of that certificate's key, presented plain or in any
   certificate over it (OpenSSH presents the certificate file it loaded at
   start, which can predate the one `ssh-proxy` minted after a refusal);
   another key is refused. Nothing in the presented certificate is used: the
   agent builds the identity from the admitted certificate and accepts it only
   when all of these hold for it; every refusal is a userauth failure and is
   logged. The prelude already applied these checks, so userauth refuses only
   what changed since (a recording key the agent dropped); a refusal by
   the device's own config (the kind, login, recording key and owner rows)
   first sends the userauth banner `localport: <code>` (RFC 4252 section 5.4;
   the codes are the finish reply's, below), any other refusal no banner:

   | Check |
   | ----- |
   | a registration was acknowledged (its key is the host key) |
   | a user certificate whose serial is the notice's serial |
   | signed by a session CA key the agent holds (`ticket_keys.json`); an unknown CA key triggers one key fetch (at most 3 s, at most once per 5 minutes) and one retry |
   | valid now within 30 s of skew, for the user name as its principal |
   | exactly the critical options `device@localport.io`, naming this device's prefix and registered key (`spki_sha256`), `idle@localport.io`: the connection's idle timeout in whole seconds, decimal without leading zeros, set by Localport from the fleet's setting (zero, any other form, or a certificate without it, is refused), and for a `files` or `ssh` certificate `files@localport.io`: the file directions its SFTP channels may use, one of `""`, `download`, `upload`, `download,upload` (any other value, or a `files` or `ssh` certificate without it, is refused), and for a `vnc` or `rdp` certificate `clipboard@localport.io`: the clipboard directions of its desktop channel, one of `""`, `copy`, `paste`, `copy,paste` (any other value, a desktop certificate without it, or the option on another kind, is refused) |
   | the kind (`kind@localport.io`) enabled in the local config (`terminal` and `ssh` need `terminal`, `files` needs `files`, `rdp` and `vnc` need `desktop` and that target) and served by this agent (`terminal`, `ssh`, `files`, `rdp`, `vnc`) |
   | for `terminal`, `ssh` and `files`: the user name listed in the local `logins`; for `rdp` and `vnc`: the user name `localport-desktop` and no `rec@localport.io` (a desktop session is never recorded) |
   | a `rec@localport.io`, when present, naming the held team recording key; a mismatch triggers one key fetch, under the same floor, and one retry |

   On Windows, a user name listed in the device's `password_logins` then needs
   `keyboard-interactive` with one prompt, `Windows password: `, without echo:
   the certificate step answers partial success and names only that method, so a
   keyboard-interactive attempt never stands alone. An empty answer, or one over
   256 bytes, fails userauth. The agent hands the answer to the launcher on the
   connection's context (monitor `logon`) and clears its copy; the launcher
   logs the certificate's login on with it (`LogonUser`, network cleartext) and
   holds the token until the context ends. A refused logon fails the method,
   and the client may answer again within the connection's 3 authentication
   attempts. Launcher requests carry no password; each helper start on the
   connection gets its own copy of the token.

   At most 8 connections run at once, detached ones included; a first connect
   past that, or one arriving while the agent shuts down, is refused in the
   prelude.
3. Channels: `session` channels, and on an `ssh` connection the port forwarding
   channels below (others are refused `prohibited`); a `terminal` connection
   has one session channel, an `ssh` or `files` connection at most 4 open at
   once. On a session channel of a `terminal` or `ssh` connection the agent
   accepts `pty-req` (cols and rows 1 to 1000, term matching
   `^[a-zA-Z0-9.+-]{1,32}$`), `window-change`, `shell` (with a PTY: the login
   shell on a terminal; without one, on `ssh` only: the login shell on pipes)
   and, on `ssh` only, `exec` (a command of at most 2 KiB, run by the login
   shell with `-c`, on Windows as `"%SystemRoot%\System32\cmd.exe" /c
   "<command>"`, on a PTY when one was requested, else on pipes with stdout and
   stderr apart). `subsystem` `sftp` is accepted on `ssh` and is the only
   request a `files` connection accepts. `env` is accepted before `shell`,
   `exec` or `subsystem` for `LANG` and `LC_[A-Z]{1,24}` only: at most 16 per
   channel, each value at most 256 bytes of UTF-8 without control characters,
   names and values together at most 1 KiB; the helper sets them after the
   login's environment. It refuses every other `env`, other subsystems,
   `x11-req`, `auth-agent-req@openssh.com`, `signal`, and every global request
   other than the port forwarding requests below. Each `shell`, `exec` or
   `subsystem` is one launcher request of kind `terminal`, `exec` or `sftp`; an
   `sftp` request serves the SFTP protocol (version 3) as the login, opening
   only regular files and directories and writing in place at the requested
   offsets. With the device's `files_root` the client sees that directory as
   `/` and no `..`, absolute name or symlink leaves it; relative paths start at
   `/`. Without it the client sees the whole file system as the login, the
   login's OS permissions the only boundary, symlinks followed as the OS
   follows them, and relative paths (and `realpath .`) start at the login's
   home with its symlinks resolved; a home that is missing or not a directory
   refuses the request. On Windows `/` is then a read-only list of the drives
   Win32-OpenSSH lists (local, removable, network and optical; not RAM disks or
   drives without a root) as `c:`, `d:`, and `/c:/Users/x` is `C:\Users\x`
   (drive letter in any case, shown lower case); a backslash in a request path
   is a separator, as in Win32-OpenSSH. A colon past the drive (an alternate
   data stream), a UNC, device or `\??\` path, a DOS device name (`NUL`,
   `COM1`; with an extension only before Windows 11), and a backslash in a
   symlink's target text are `SSH_FX_FAILURE`; readlink answers in `/c:/` form,
   and a target with no such form (UNC, volume) is `SSH_FX_FAILURE`; a rename
   or link across drives is `SSH_FX_FAILURE` (the OS refuses it; nothing is
   copied). `statvfs@openssh.com` answers for the file system holding the path,
   a file or a directory, through symlinks, junctions and mounted folders
   (`files_root`'s with one; none for the Windows `/`); a missing path is
   `SSH_FX_NO_SUCH_FILE`. On Windows the available blocks are those the login's
   quota allows. On a `files` connection, once the file server started and
   before the `subsystem` reply, the agent sends the channel one request
   `files-session@localport.io` with want-reply false, so it arrives before the
   reply and all SFTP data; an `ssh` connection gets none. Its payload is one
   SSH string holding JSON `{"confined": bool, "home"?: string, "whole_disk"?:
   true, "full_disk_access"?: string}`: `confined` is true when the server
   serves one folder as `/` (`files_root`, or the login's home on macOS without
   Full Disk Access); `home` is the login's home relative to that folder, slash
   separated, `.` when equal, present only when confined and the home is inside
   the folder (compared with symlinks resolved, case-insensitively on Windows)
   and at most 1024 bytes JSON-encoded; `whole_disk`, only beside `confined`,
   marks a served folder that resolves to the file system root `/` (never on
   Windows); `full_disk_access` is the launcher's reading for the request
   (`granted`, `denied` or `unknown`), macOS only. It never carries an absolute
   path. The request carries the certificate's `files@localport.io` access
   (`files_download`, `files_upload`; only an `sftp` request may): without
   download an open for reading is refused `SSH_FX_PERMISSION_DENIED`, a
   read-write open needs both directions, and without upload every change (open
   for writing, setstat, rename, posix-rename, remove, mkdir, rmdir, symlink,
   link) is, as OpenSSH `sftp-server -R`; listing, stat, readlink and realpath
   are always served, and each refusal is a file event with result
   `permission_denied`. A shell or exec on an `ssh` connection is not
   restricted by it. A refusal accepts the shell, exec or subsystem request,
   then writes `localport: <code>` to the channel's stderr
   (`login_not_allowed`, `root_login_not_allowed` for a uid 0 login or, on
   Windows, a member of Administrators on a device without
   `allow_root_login`, `kind_disabled`, `agent_busy`, `kind_unavailable`,
   `launcher_unavailable`, `recording_unavailable` for a Strict channel whose
   recording did not open, `full_disk_access_required` on macOS, below), sends
   `exit-status` 255, EOF and closes the channel, as sshd ends a session it
   turns away with a message: a failed request carries no reason, and
   OpenSSH's `ssh` exits on one before it prints stderr that came with it. A
   request that is malformed or not served (a bad payload, a second shell,
   another subsystem) fails without a reason. The messages PAM gives the login's session setup (an
   expiry warning, the `/etc/nologin` text) are written to the channel's
   stderr, one line each ending in CRLF, before the session's output or the
   refusal line; a port forward has no stderr, so the agent logs them. Shell
   and exec run through the login's shell, so an account whose shell is
   `nologin` or `false` refuses them itself, as under sshd; SFTP and port
   forwarding run the agent's own file and forward servers as the login and
   follow the device config, not the login shell. The helper's exit becomes
   `exit-status`, or for a Unix helper killed by a signal `exit-signal` (the
   RFC 4254 name without `SIG`, `<name>@localport.io` outside its list,
   core-dumped false), then the channel closes; a Strict channel whose
   recording fails ends with `localport: session ended: recording_failed`.

   On macOS no session makes the agent's code or Apple's tools raise a privacy
   (TCC) dialog on the device's screen. The launcher reads its Full Disk Access
   for every `shell`, `exec`, `sftp` and port forwarding request:
   - `sftp` with it `granted` works as on any Unix device. Otherwise the
     session is confined to `files_root`, else the login's home, and never
     looks inside the folders macOS gates: Desktop, Documents, Downloads and
     Library in each home under `/Users` and in the login's home, any
     `*.photoslibrary` folder, `/Volumes` and `/Network`. Each name is
     resolved one component at a time with lstat and readlink, so a symlink
     cannot reach them either; opening, listing or changing one answers
     `SSH_FX_PERMISSION_DENIED`, while its own entry still lists and stats in
     its parent. A `files_root`, else the login's home when no `files_root`
     is set, inside or equal to one of them refuses the request
     `full_disk_access_required`; with a `files_root`, a login's home inside
     one is not read.
   - With it `granted`, a shell runs as the launcher's child and the grant
     applies. Without it the shell starts as its own responsible process
     (`localport-session shell-exec`), so Apple tools get a silent "Operation
     not permitted" on protected folders; a program the user runs is its own
     responsible process and may still ask on the Mac. A macOS that cannot
     start it that way refuses the request `full_disk_access_required`. When
     that start fails, the session's stderr gets `localport:
     session_start_failed` and it exits 127; no shell runs.
   - Port forwarding with it `granted` works as on any Unix device.
     Otherwise the networking helper, which gets the reading in its
     environment (`LOCALPORT_FULL_DISK_ACCESS`), refuses a unix socket dial or
     listen whose path lies inside one of the folders `sftp` never looks
     into, resolved the same way against the login's home, with
     `permission_denied`. A grant removed while forwards run does not end
     them; the reading of the next networking helper applies.
   - A shell or `sftp` session started with it `granted` ends with
     `localport: session ended: full_disk_access_revoked` when the grant is
     removed while it runs:
     the launcher and the session's own helper each re-read it every 30
     seconds. An unreadable state leaves the session running.
   - Every login, session-account sessions included, runs in its own BSM audit
     session as under Apple's sshd: the login's audit user id, flags remote and
     authenticated, a TTY flag for a PTY, the client address as terminal id
     (`0.0.0.0` port 0 when the edge reported none). A failure refuses the
     request `internal`. Linux sets the login uid through `pam_loginuid`;
     Windows has no equivalent.

   Port forwarding (RFC 4254 section 7, OpenSSH PROTOCOL section 2.4) is
   served on an `ssh` connection only, when the device's config enables
   `forwarding` and the certificate carries the direction's flag extension:
   `port-forwarding-local@localport.io` for local forwards,
   `port-forwarding-remote@localport.io` for remote forwards. Otherwise a
   forwarding channel is refused `prohibited` and a forwarding global request
   is answered false.

   | Direction | Requests | Platforms |
   | --------- | -------- | --------- |
   | local | channel `direct-tcpip`, a destination the device's `permit_open` allows (below) | all |
   | local | channel `direct-streamlocal@openssh.com`, an absolute path of at most 104 bytes | Linux, macOS |
   | remote | global `tcpip-forward`, `cancel-tcpip-forward`: bound on `127.0.0.1` (on `::1` when the client names `::1`) whatever address the client names; port 0 answers the bound port; each accepted connection opens a `forwarded-tcpip` channel | all |
   | remote | global `streamlocal-forward@openssh.com`, `cancel-streamlocal-forward@openssh.com`: socket created with mask 0177, an existing path refused; each accepted connection opens a `forwarded-streamlocal@openssh.com` channel | Linux, macOS |

   A local forward channel is refused with an SSH reason and a code as its
   message:

   | Reason | Message | When |
   | ------ | ------- | ---- |
   | `prohibited` | `port forwarding is not permitted` | not an `ssh` session, the device does not serve forwarding, or the admission does not grant local forwards |
   | `prohibited` | `unix socket forwarding is not served on this platform` | `direct-streamlocal@openssh.com` on Windows |
   | `prohibited` | `prohibited` | `permit_open` refuses the destination |
   | `resource shortage` | `forward limit reached` | the connection's or the device's forward channel limit is reached, or the connection is ending |
   | `connect failed` | `invalid` | a malformed open, or a host or path out of bounds |
   | `connect failed` | `connection_refused`, `unreachable`, `permission_denied`, `address_in_use`, `path_exists`, `unsupported`, `invalid`, `limit` | the networking helper's dial failed with that code |
   | `connect failed` | `launcher_unavailable`, `login_not_allowed`, `root_login_not_allowed`, `kind_disabled`, `agent_busy`, `full_disk_access_required`, `kind_unavailable` | the networking helper did not start, with the session refusal of that name |
   | `connect failed` | `recording_unavailable`, `recording_required` | a Strict recording could not start, or a resume requires one this connection lacks |
   | `connect failed` | `helper_failed` | the networking helper failed or ended, or a dial failed without a code |

   `permit_open` in the device's `agent.yaml` entry (`--permit-open` on `up`
   and `set`, at most 64 entries) limits `direct-tcpip` destinations. Entries
   are `host:port`, `host:lo-hi`, `CIDR:port`, `CIDR:lo-hi`, `*:port` and
   `*:*` (an IPv6 address or CIDR in brackets). The session helper passes
   them to the networking helper in its environment
   (`LOCALPORT_PERMIT_OPEN`), never on its command line, which other local
   accounts can read; a networking helper started without it serves
   nothing. The networking helper checks
   every address the destination resolves to, before each connect attempt:
   an address or CIDR entry matches the address, a host name entry matches
   the name the client sent, and `*` matches any. Without `permit_open`
   every destination is allowed except link-local addresses
   (169.254.0.0/16, fe80::/10, link-local multicast) and the cloud metadata
   addresses fd00:ec2::254 and 100.100.100.200; with it, only its entries
   are, and those addresses only through an address or CIDR entry holding
   them, never through `*` or a host name, so a name that resolves to a
   metadata address is refused. An IPv6 address under the NAT64 well-known
   prefix 64:ff9b::/96 (RFC 6052) or the local-use prefix 64:ff9b:1::/48
   (RFC 8215) counts as one of those addresses when the IPv4 address it
   embeds is one; a network-specific NAT64 prefix cannot be known on the
   device and is not decoded. An IPv4-mapped CIDR entry (`::ffff:0:0/96`
   and inside it) is refused at parse, since addresses are matched as IPv4.
   A refused destination answers the channel
   `administratively prohibited` with the message `prohibited`, and the
   helper logs the destination. `direct-streamlocal@openssh.com` paths are
   not subject to it.

   One connection holds at most 32 forward channels (local and
   forwarded together) and 8 remote listeners; the device's connections
   together hold at most 64 forward channels. Past a limit a channel is
   refused `resource shortage` and a listen is answered false. Session
   channels keep their own limit of 4.

   Every dial and listen runs in the connection's networking helper: a
   launcher request of kind `forward` at the first allowed forward starts it
   as the login, and it ends with the connection. On Linux and macOS it
   passes each connected socket back to the agent, which relays the socket
   and the channel directly; on Windows each forward's bytes ride the
   helper's pipe with a 64 KiB credit window per forward and direction. When
   the helper exits, the connection's forwards end and later forwarding
   requests on it are refused (`helper_failed`); the connection continues.
   Forwarded data, both ways, counts as activity for the idle timer.

   A desktop connection (`rdp` or `vnc`) serves one channel of its kind's
   type, `rdp@localport.io` or `vnc@localport.io`, with an empty open
   payload, and nothing else: any other type (`direct-tcpip` and the other
   kind's type included) or a payload is refused `prohibited`, a second
   channel `resource shortage`, and every global request is answered false.
   A `prohibited` refusal before the channel opened ends the connection;
   one after it leaves the channel serving.
   The agent dials the device's configured target of the kind itself, with
   a 10 s timeout, without a helper. A failed dial refuses the channel
   `connect failed` with `connection_refused` or `unreachable` (a timeout
   included); the channel is accepted only after the dial succeeds.

   The handshake before the relay is bounded. From the channel's accept, the
   client has 30 s to send its part, up to the last client read before the
   key question (for `rdp` the request PDU; for `vnc` the client's last
   version, type or VeNCrypt reply); past it the connection ends
   `desktop_handshake_timeout`. Each target read and write has a 30 s
   deadline, which ends it `desktop_handshake_timeout` too; the deadlines
   are cleared before the relay. Waiting for the reply to
   `desktop-key@localport.io` has no handshake bound. Both bounds keep
   running while the connection is detached, so a network drop during the
   handshake ends it rather than resuming it. A target EOF or I/O error,
   before or during the relay, ends `desktop_target_closed`; a client EOF or
   close ends it `exited`, with nothing told. When the connection's own end
   (idle, shutdown, a kick, the client's drop) closes the target first, that
   end is the reason, not the target's close.

   On a `vnc` connection the agent reads the VNC handshake (RFC 6143 section
   7.1, as noVNC speaks it), forwarding each byte it admits unchanged: the
   server's ProtocolVersion (`RFB ddd.ddd\n`; the repeater's `000.000` is
   refused), the client's (`RFB 003.003`, `003.007` or `003.008`), the security
   type list and the client's choice (3.3: the server's `u32` choice), and for
   VeNCrypt (19) its versions, ack, subtypes and the client's subtype. When the
   choice or the VeNCrypt subtype is RA2ne (6) it reads the server's RSA key
   (`u32` bit length, 1024 to 8192, then modulus and exponent of `ceil(bits/8)`
   bytes each) and holds it for the key step below, whose key is the SHA-256 of
   exactly those length, modulus and exponent bytes; the key question's payload
   is that hash in lowercase hex (SSH string) and whether it is pinned
   (boolean). After a true reply it forwards the key. Once a key is pinned for
   the target, a handshake that chooses no RA2ne ends `desktop_key_downgraded`.
   A malformed handshake ends `desktop_handshake_invalid`.

   The security types are those noVNC 1.7.0 runs and the agent frames: None
   (1), VNCAuth (2), RA2ne (6), Tight (16), VeNCrypt (19), XVP (22), ARD (30)
   and MSLogonII (113); VeNCrypt subtypes None, VNCAuth, RA2ne, Tight, XVP,
   ARD, MSLogonII and Plain (256). Any other choice, every stream-encrypting
   type included (RA2 5, VeNCrypt TLS and X509 257 to 262), ends the
   connection `desktop_protocol_violation` before it reaches the other side.
   A server's refusal (type 0 under 3.3, an empty list under 3.7 and 3.8) is
   forwarded with its reason of at most 4 KiB and ends the connection.

   The agent then frames the rest of the handshake per security type, forwarding
   each message: authentication, the Tight NOTUNNEL tunnel and None, VNCAuth or
   UnixLogon (129) sub-authentications only, SecurityResult (a failure and its
   3.8 reason are forwarded and end the connection), ClientInit and ServerInit.
   Every length is bounded before it is read. After ServerInit it frames every
   message in both directions, and streams rectangle bodies as they arrive.
   These end the connection `desktop_protocol_violation`: an unknown message
   type, a length past its bound, a rectangle in an encoding no forwarded
   `SetEncodings` kept, a negative `CutText` length, a `SetPixelFormat` after
   the first `SetEncodings`, `FramebufferUpdateRequest` or
   `EnableContinuousUpdates`, a 24-bit `SetPixelFormat` of 8-bit channels at
   shifts that are not byte-aligned, and an extension message whose
   pseudo-encoding no forwarded `SetEncodings` kept.

   Client to server the agent allows `SetPixelFormat` (8, 16 or 32 bits per
   pixel), `SetEncodings`, `FramebufferUpdateRequest`, `KeyEvent`,
   `PointerEvent`, `ClientCutText`, and with their pseudo-encoding
   `EnableContinuousUpdates`, `ClientFence`, `SetDesktopSize`, xvp and the
   QEMU extended key event. `SetEncodings` is forwarded reduced to Raw,
   CopyRect, RRE, Hextile, Zlib, ZRLE, Tight, TightPNG and the pseudo-encodings
   quality level, compress level, DesktopSize, LastRect, ExtendedDesktopSize,
   DesktopName, Cursor, XCursor, Fence, ContinuousUpdates, QEMUExtendedKeyEvent,
   QEMULedEvent and Xvp; every other entry is removed, Extended Clipboard
   (0xC0A1E5CE), ExtendedMouseButtons, H.264 and JPEG among them. Server to
   client it allows `FramebufferUpdate`, `SetColourMapEntries`, `Bell`,
   `ServerCutText`, `EndOfContinuousUpdates`, `ServerFence` and xvp.

   `ServerCutText` passes only when the connection's current certificate
   allows `copy`, `ClientCutText` only when it allows `paste`, and each only
   up to 1 MiB. A refused `CutText` is consumed and the session continues. A
   resume certificate's directions apply from its next `CutText`. Typed
   keystrokes and the screen are not restricted.

   On an `rdp` connection the agent is an RDCleanPath gateway (the protocol
   IronRDP's web client speaks). It reads one DER RDCleanPath request PDU
   of at most 16 KiB: version 3390, a `destination` and an
   `x224_connection_pdu`, optionally `proxy_auth`, and no other field (a
   `preconnection_blob`, `server_auth` or the VMConnect form is refused);
   `destination` and `proxy_auth` are ignored and never logged, and bytes
   after the PDU enter the relay first. The X.224 Connection Request, one
   TPKT of at most 512 bytes whose length field equals its size, goes to
   the target unchanged. The target's Connection Confirm is read as one
   TPKT of 11 to 512 bytes: a Negotiation Failure is sent to the client as
   an RDCleanPath error PDU (code 2, the confirm as `x224_connection_pdu`)
   and ends `rdp_negotiation_failed`; a confirm without a Negotiation
   Response (Standard RDP Security) or selecting a protocol other than TLS
   (1), CredSSP (2) or CredSSP with Early User Authorization Result (8) ends
   `rdp_security_refused`. The agent then runs TLS 1.2 or later with the
   target, without a server name and without chain verification; a TLS
   alert or protocol error ends `rdp_tls_failed`. Its ClientHello is the one
   RDP clients send: under TLS 1.3 it offers psk_key_exchange_modes
   (psk_dhe_ke), and under TLS 1.2 the session ticket extension, yet it
   never resumes a session, so every connection runs a full handshake in
   which the target proves the key checked below. The Windows RDP listener
   ends a TLS 1.3 session whose client offered no psk_key_exchange_modes
   once the client stays silent, as the agent does during the key question.
   The key is the SHA-256 of the leaf certificate's SubjectPublicKeyInfo;
   the key question's payload is, as SSH wire values: string that hash in
   lowercase hex, boolean pinned, string the certificate's SHA-256 (whole
   DER) and string its SHA-1 (the Windows thumbprint), both lowercase hex,
   string subject and string issuer (RFC 4514, each at most 512 bytes),
   boolean self-signed (subject and issuer equal), uint64 notBefore and uint64
   notAfter (Unix seconds). After a true reply the agent sends the
   RDCleanPath response PDU (version 3390, the confirm as
   `x224_connection_pdu`, every peer certificate's DER leaf first as
   `server_cert_chain`, an empty `server_addr`, which marks the PDU as a
   response and keeps the target's address from the client) and relays
   the channel and the TLS plaintext through its RDP filter; nothing from
   the target reaches the client before then. A malformed request or
   confirm ends `desktop_handshake_invalid`.

   The RDP filter frames every byte of the plaintext and forwards only what
   it frames; anything else ends the connection `desktop_protocol_violation`
   (section numbers are those of MS-RDPBCGR, MS-RDPECLIP and MS-RDPEDYC):
   - CredSSP, under CredSSP (2) and CredSSP with Early User Authorization
     Result (8): each TSRequest in either direction is one DER SEQUENCE
     (tag 0x30) of at most 64 KiB with definite lengths, read by its outer
     length, so bytes glued after it are framed on their own. The client's
     exchange is over at its TSRequest carrying `authInfo`; under protocol 8
     the server's 4-byte Early User Authorization Result (0 or 5) follows.
     The next client byte must start a TPKT. Under TLS (1) the first byte
     must.
   - Slow path: a TPKT of at most 16 KiB plus 4 holding one X.224 Data TPDU
     with EOT set and one MCS PDU: client to server Connect Initial (first),
     Erect Domain, Attach User, Channel Join, Send Data Request and
     Disconnect Provider Ultimatum; server to client Connect Response
     (first), Attach User Confirm, Channel Join Confirm, Send Data
     Indication and Disconnect Provider Ultimatum. Every MCS PDU is decoded
     to its exact aligned-PER size (T.125), and a byte left in the TPKT ends
     the connection: Erect Domain is two integers of 1 to 4 bytes each,
     Attach User 1 byte, Channel Join 5 bytes from the attached user's
     initiator, Disconnect Provider Ultimatum 2 bytes, Attach User Confirm 2
     bytes or 4 with its initiator, Channel Join Confirm 6 bytes or 8 with its
     channel id. Fast-path PDUs (action 0,
     no security flags) are framed by their length and forwarded; they
     carry no channel data (2.2.8.1.2, 2.2.9.1.2).
   - Static channels: the Connect Initial's CS_NET (at most 31 channels) may
     name only `drdynvc` and, when the certificate allows a clipboard direction,
     `cliprdr` (names compared case-insensitively). Any other name, or `cliprdr`
     with no direction allowed, ends the connection `desktop_channel_refused`
     before the Connect Initial reaches the target; the agent never rewrites
     CS_NET. The Connect Response must select no RDP Standard Security
     encryption; its SC_NET maps the names to channel ids. The I/O, message,
     static and user channel ids must be non-zero and distinct, or the
     connection ends. Send Data on any id other than the I/O channel, the
     message channel, the user channel from Attach User Confirm and the mapped
     `cliprdr` and `drdynvc` ids, or a client Send Data from another initiator,
     ends the connection.
   - Chunks: on `cliprdr` and `drdynvc` a chunk with `CHANNEL_PACKET_COMPRESSED`
     or a compression type, or larger than the negotiated chunk size, ends
     the connection. The chunk size is the server's `VCChunkSize` when both
     the Demand Active and the Confirm Active carry it (a server value
     outside 1,600 to 16,256 ends the connection), else 1,600 (3.1.5.2.1);
     each Demand Active and Confirm Active, a reactivation after a
     Deactivate All included, replaces its side's value. While an exchange
     runs, from the Demand Active to its Confirm Active, an incoming chunk may
     be as large as the larger of the sizes before and after it, and the
     agent writes at the smaller. Chunks reassemble by
     `CHANNEL_FLAG_FIRST` and `LAST` up to 1 MiB plus 64 KiB on `cliprdr`
     and 1,600 bytes on `drdynvc`; a successful Format Data Response past
     the bound is discarded chunk by chunk, not buffered. The agent writes
     the messages it forwards or sends in chunks of the negotiated size.
   - Dynamic channels (`drdynvc`): the agent frames Capabilities (5),
     Create (1), Data First (2), Data (3) and Close (4) (2.2). The client's
     Capabilities Response must carry version 1 or 2, so compressed data,
     which needs version 3 on both sides (2.2.3.3, 2.2.3.4), never appears;
     a version 3 response, Data First Compressed (6), Data Compressed (7)
     and Soft-Sync (8, 9, which serve multitransport tunnels only) end the
     connection. Only `Microsoft::Windows::RDS::DisplayControl` opens: the
     agent answers a server Create Request for any other name with a
     Create Response of `STATUS_NOT_FOUND` (0xC0000225) and the client never
     sees it. A Data First whose length is less than its data ends the
     connection. Each channel id is in one state, and these PDUs move it
     (any other ends the connection, except a Close, which is dropped,
     3.2.5.2):

     | State | Server | Client |
     |---|---|---|
     | none | Create: pending, or refused (client closed) | |
     | pending | Close: server closing | Create Response: open, or client closed on failure |
     | open | Data; Close: server closing | Data; Close: client closed |
     | server closing | | Create Response: dropped (none on failure); Data: dropped; Close: none (the answer, 1.3.3.3) |
     | client closed | Create: pending, or refused; Data: dropped | |

     Client closed (a channel the client closed or declined, or the agent
     refused) keeps the most recent 8 ids, as IronRDP's client drops data
     for a channel it declined; at most 8 ids are pending, open or server
     closing.
   - Clipboard (`cliprdr`), per the connection's current certificate: Clipboard
     Capabilities reach the peer as one general capability set the agent builds,
     with the sender's version (1 or 2) and only `CB_USE_LONG_FORMAT_NAMES` of
     its flags; other sets are dropped, and a PDU without exactly one general
     set ends the connection. Monitor Ready passes server to client. A Format
     List from the server passes only when `copy` is allowed, from the client
     only when `paste` is, reduced to CF_TEXT (1), CF_OEMTEXT (7),
     CF_UNICODETEXT (13) and CF_LOCALE (16). A list refused or reduced to
     nothing is answered by the agent with a Format List Response OK, in order
     behind the receiver's answers to the sender's earlier lists, and when the
     receiver held a list in that direction the agent sends it an empty Format
     List and absorbs its answer; a resume that narrows a direction does the
     same at the next `cliprdr` PDU. A Format Data Request passes only for a
     format of the list the agent forwarded that way; the agent answers any
     other with `CB_RESPONSE_FAIL`, in order behind the answers to earlier
     requests (at most 64 outstanding per direction). A Format Data Response
     passes only as the answer to the oldest outstanding request, while its
     direction is allowed, and up to 1 MiB; otherwise the requester gets
     `CB_RESPONSE_FAIL`. A File Contents Request is answered `CB_RESPONSE_FAIL`
     with its stream id; File Contents Responses, Lock, Unlock and Temporary
     Directory are dropped. Every length is checked before use. Typed keystrokes
     and the screen are not restricted.

   The key step, both kinds: a key other than the one pinned for the device's
   target of the kind ends the connection `desktop_key_changed` (the agent logs
   the target and both hashes); otherwise the agent sends the channel request
   `desktop-key@localport.io` (want-reply true) with the kind's payload, a
   pinned key included. A false reply ends it `desktop_key_rejected`; a true one
   pins an unpinned key. A device holds one pin per kind, naming the target it
   was pinned for; after the configured target changes, the key question is
   asked again and a true reply replaces that pin. An unreadable pin store ends
   `desktop_key_unavailable`. The pins live in `desktop_pins.json` (see Agent
   state); `localport set <device> --rdp-reset-pin` or `--vnc-reset-pin`
   forgets the kind's pin, or removes the whole file when it is unreadable.

   The agent then relays the channel and the target until either ends; the
   channel's end, or its refusal after the dial, ends the connection, and
   every end of the connection closes the target connection. The agent
   answers every other request on the channel false. Data from the client
   on the channel and global requests (the browser's `keepalive@openssh.com`)
   count as activity for the idle timer; target output does not. A recorded
   connection writes an asciicast event `p` at each listen, cancel, forward
   open and forward close (direction, kind, address, result, bytes in and
   out), never the forwarded bytes; under Strict a `p` event the recorder
   cannot take ends the connection `recording_failed`.
4. End: the agent closes the connection, after writing
   `localport: session ended: <reason>` to each open channel's stderr, for
   `idle` (the admitting certificate's `idle@localport.io` timeout without
   client channel data or a global request, on every kind; after a resume,
   the resume certificate's timeout applies at once, decided once the resumed
   stream is installed, so a resume past it ends `idle` over that stream),
   `shutdown` (the control session is ending), `config_changed`
   (`localport set` changed the device's entry and the agent reloaded it; the
   device's other sessions end too), `exited` (the channel of a `terminal`
   or desktop connection, or the last channel of a `files` connection, closed
   or was refused, a Strict recording failure on it included), the desktop
   handshake's
   `desktop_handshake_timeout`, `desktop_target_closed` (also during the
   relay), `desktop_key_changed`, `desktop_key_downgraded` (`vnc`),
   `desktop_key_rejected`, `desktop_key_unavailable`,
   `desktop_handshake_invalid`, `rdp_negotiation_failed`,
   `rdp_security_refused` and `rdp_tls_failed` (`rdp`) (step 3),
   `desktop_protocol_violation` (step 3, also during the relay),
   `desktop_channel_refused` (`rdp`, during the relay),
   `recording_failed` (a Strict connection's port forwarding events could not
   be recorded) and, on one
   channel, `helper_failed` (the session helper's channel ended without an
   exit or an end frame) or `full_disk_access_revoked` (macOS, the helper's
   end frame: Full Disk Access was removed during a session started with
   it). A macOS shell that could not start as its own responsible process
   writes `localport: session_start_failed` (not `session ended:`) and exits
   127. Once the session's process exited, the helper closes the login's
   utmp entry and PAM session first, then delivers the remaining output and
   the exit or end frame within 30 seconds; a channel the agent stops reading
   for longer ends without them (`helper_failed`). A client that closes the
   connection ends it without a reason. A desktop connection's channel has no
   stderr: before closing it for a reason, unless the channel already ended,
   the agent sends the channel request `end@localport.io` (want-reply false)
   whose payload is one SSH string, the reason (one or more of `[a-z_]`).

Reconnect: a failed dial or bind, and a mux that drops, are retried for the
life of the control session with full-jitter backoff from 1 s, doubling to a
60 s cap. The backoff resets only after a mux whose accept stream the edge
answered with `200` stayed up for 30 s; a bind that is acked but whose accept
stream fails, or a mux that drops sooner, keeps it growing. The first failure
after a reset is logged as a warning, later ones at debug level. The port mux
is independent of it.

Stop: when the control session ends or the agent stops, the agent first asks its
session handler to shut down (connections end with `shutdown`, handshakes in
progress are aborted, session processes are ended: SIGHUP, then SIGKILL at
5 s, and each channel waits at most 3 s for its recording's final segment
to reach the uploader), waits for that at most 15 s, then closes the mux
connection. The connection is never closed before that step.

## Resumable connections

A session connection survives a lost stream (network drop, edge restart) for
5 minutes: the layer runs below SSH, so every channel and forward carries on.
Code: `internal/session/resume.go` and `resume_prelude.go`; the browser client
implements the same layer, and both pin one wire vector
(`TestResumeWireVector`). A connection does not survive an agent restart.

Prelude messages are a 4-byte big-endian length (at most 16 KiB) and the
x/crypto SSH wire encoding of one message (`sshtype` 160 to 167, version 1; the
agent refuses any other version). The edge relays them like any bytes.

| Step | Sender | Message |
| --- | --- | --- |
| first connect | client | hello: version, fresh X25519 key, the certificate the edge admitted; unsigned |
| | agent | hello reply: status, the device root's fresh nonce, fresh X25519 key, a random 16-byte handle, its host key, its host-key signature |
| | client | finish: the client's signature with its certificate key over the transcript of the hello and the hello reply, so over the nonce, sent only after it verified the reply under the pinned host key |
| | agent | finish reply: status 0 once the agent and the device root admitted the connection, else 1; reason: the code of a refusal by the device's own config (`login_not_allowed`, `kind_disabled`, `kind_unavailable`, `recording_unavailable`, `no_owner`, `not_owner`), empty for any other refusal and for status 0; the client starts SSH only after status 0 |
| resume | client | resume: version, handle, fresh X25519 key, bytes received, close (boolean), the resume certificate, the client's signature |
| | agent | resume reply: status, fresh X25519 key, its host-key signature, reason (as the finish reply's, for a resume certificate the device's own config refuses) |
| | client | proof: `HMAC-SHA256(token, transcript)`, sent only after it verified the reply under the pinned host key |
| | agent | proof reply: status, bytes received (status 0 to a resume that is not a close, else 0), end reason (empty unless status 4), MAC: `HMAC-SHA256(token, transcript of resume and resume reply ‖ the proof reply encoded with an empty MAC)` |

- Signatures cover SHA-256 of the messages so far with their signature fields
  empty, prefixed by `localport-resume-client-v1` or `localport-resume-agent-v1`
  and a zero byte. The token is HKDF-SHA256 over the first connect's X25519
  shared secret, salted with its transcript, info `localport-resume-v1`; it
  never crosses the wire, so a relay cannot resume.
- The agent verifies a resume's signature with its certificate's key before
  anything else about it: no CA key refresh, admission or claim of the handle
  happens for one that does not verify. A resume certificate that no held CA
  key signs, after one CA key refresh for the unknown key, is refused before
  the handle is claimed. A hello carries no signature; a certificate of an
  unknown CA key is refreshed for only after the finish proves its key.
- The agent verifies a hello's certificate signed by a held CA key at once
  and refuses it without a reason. It applies the device's own config (kind,
  login, recording key, owner) only after the finish proved the certificate's
  key, so a reason goes only to the key's holder, never to a client holding a
  copy of the certificate. A refusal reason is display only: like the status,
  it is not signed.
- The agent admits a connection as userauth admits a certificate (table above,
  serial the notice's), and binds the connection to the certificate's key. It
  admits a resume only for a live handle or an end record (below), with a
  resume certificate (critical options exactly those of the table above plus
  `resume@localport.io`, naming the original serial in lowercase hex) for the
  same subject, kind, login and key that passes the local checks a hello does
  (kind and login enabled, recording key held, table above), and only then
  checks the proof, before it resends anything. An installed resume runs the
  connection under the resume certificate and the resume stream's session id:
  later recordings name that id and carry that certificate, and its forwarding
  extensions apply from then on, so a direction it no longer allows ends that
  direction's listeners and forwarded connections; an SFTP channel started with
  a file direction its `files@localport.io` no longer allows ends
  `files_narrowed`, written to its recording as an asciicast marker of that
  label. A resume whose certificate names a recording that a started channel or
  the running forwards helper cannot meet (never recorded, under either policy,
  or recording failed under Strict) is answered 3 and ends the connection with
  the logged reason `recording_required`; a start in progress across such a
  resume is refused with `recording_required`.
- Statuses: 0 ok, 1 `resume_refused`, 2 `resume_busy` (another resume of the
  handle runs; retry), 3 `resume_lost` (no such connection or end record, or
  a position outside the send buffer), 4 ended (proof reply only: the
  connection ended while detached; the reply's end reason says why, and the
  resume is final). A failed proof is answered 1 and changes nothing: an
  attached stream stays attached, the connection runs on, and any number of
  attempts may follow, one at a time per handle (status 2) and each within
  the handshake timeout. Only a verified proof detaches a still attached
  stream; the agent then sends its received position in the proof reply. The
  client verifies the proof reply's MAC before it acts on any field, and a
  position outside its own send buffer then loses the connection: the client
  closes the stream, and the agent ends the connection at its detach
  deadline.
- End record: a connection that ends while detached, for a reason the agent
  decides and did not tell the client (any end but a client's close or close
  resume, `resume_lost` and `recording_required`), leaves a
  record of its certificate binding, received position, token and reason.
  Before SSH userauth completes, only a Shutdown or config change ending the
  handshake leaves one, attached or detached, since the abort closes the
  stream without telling the client; a handshake timeout or failure leaves
  none. A connection leaves at most one record, and an end that leaves none
  is not followed by a detach timeout record. A resume of the handle passes
  the same checks, with the same replies, as on a live handle; once its proof
  verifies it is answered 4 with the reason (a close resume: 0), and the
  record is deleted. A failed proof leaves the record, as it leaves a live
  handle. A record lives 5 minutes from
  the end, at most 8 are kept (the oldest goes first), and none survives an
  agent restart; a resume that finds none is `resume_lost`. Clients accept a
  reason of at most 64 bytes of `[a-z_]` and treat any other as unknown.
- A close resume (close true) is how a client that lost its stream ends the
  connection at once instead of leaving it to the detach deadline. It passes
  every check a resume does, proof included; the agent then answers 0 and
  ends the connection as a received closeTag does, whatever the position, and
  no later resume of the handle attaches. A refused close resume leaves the
  connection detached.

After the prelude each side sends frames `uvarint ack | uvarint len | data`:
`ack` is the count of bytes received since its last ack, `data` at most
128 KiB. A side keeps every byte it wrote until it is acked, at most 2 MiB; a
write blocks while the buffer is full. A resume resends from the position the
peer reported. A deliberate close (the SSH layer closes the connection, or
`ssh-proxy`'s input ends) sends what is buffered, then the ack value
`0xffffffffffffffff` (closeTag): the peer ends the connection instead of
waiting. The closing side keeps reading until the peer closes the stream, at
most 2 s.

On the agent a stream that ends without a closeTag detaches the connection: it
keeps its session slot, channels and helpers, and every recording gets an
asciicast marker `detach` (then `attach` on a resume). The detach deadline is
fixed when the connection's last stream ends, 5 minutes later, and only an
installed resume clears it: a refused or failed resume attempt never moves it
(the handle is not secret). An attempt in progress is not cut off; a deadline
that passed meanwhile ends the connection `detach_timeout` when the attempt
ends. Attempts on one connection run one at a time: a resume arriving while
another attempt runs is `resume_busy`, and one arriving after the deadline with
no attempt running ends the connection `detach_timeout` and is answered from
its end record. Shutdown, a config change, the idle timeout and a handler panic
end detached connections as attached ones.

## Session recording

A `terminal`, `ssh` or `files` certificate may carry `rec@localport.io`:
`{"policy","pub_sha256"}`, where `pub_sha256` is the unpadded base64url SHA-256
of the team recording public key (43 characters) and `policy` `best_effort` or
`strict`; the userauth checks are in the table under [Session
mux](#session-mux). On a recorded connection every `shell`, `exec` or `sftp`
subsystem opens its own recording before its helper starts: a fresh UUIDv7
recording id, and the session id from the notice (`session_id`) of the stream
the connection runs on (a resume's, after a resume), so every channel of every
connection, including multiplexed channels (OpenSSH ControlMaster) and repeat
connections on one certificate, has its own recording. A Strict channel whose
open fails within 5 s is refused (`recording_unavailable`) and other channels
are unaffected; a Best effort one runs unrecorded. A recorded `shell` or `exec`
writes `localport: this session is recorded` to its stderr before any helper
output; an `sftp` channel, whose client shows no stderr, does not. The agent
records the channel's output, resizes and exit (or the end marker), seals it in
segments and delivers them over its session mux. The open carries the admitting
certificate (`certificate`, base64url, at most 8 KiB), from which the control
plane creates the recording; the edge forwards the open only for a connection
its session mux carries and adds when it admitted that certificate, so a
channel that starts after a short-lived certificate expired is still recorded. The spool's `meta.json` keeps the
certificate and the session id so a resumed open after a restart sends them
again. Code: `internal/recording/`, `internal/session/recorder.go`,
`internal/tunnel/recording_client.go`.

Format: the plaintext is asciicast v3, one JSON line per event (header, then `o`
output, `r` resize, `f` file activity, `p` port forward, `x` exit and `m`
marker events; an `sftp` channel's header has the default size, 80 by 24). The
header's `term.type` is the pty-req TERM of a channel with a PTY, left out
otherwise; its `command` is an `exec` channel's command line (`""` for a login
shell on pipes), left out for every other channel. A player renders LF as a new
line only for a header with `command` and no `term.type`. A
recording whose shell did not exit (an `sftp` or forwards recording, a channel
closed by the client) ends with the marker `end` at the time the channel
closed, so its length is the channel's; a recording stopped early (spool full,
disk low, failure) ends at its last delivered event. An `f` event's data is a
JSON object string: `op` (`exec`, `read`, `write`, `mkdir`, `rmdir`, `remove`,
`rename`, `setstat`, `symlink`, `link`, `list`), `path`, `target` (rename,
symlink, link), `command` (exec, at most 2 KiB), `bytes` (read and write: one
event when the handle closes, with the bytes moved) and `result` (`ok`,
`no_such_file`, `permission_denied`, `file_exists` or `failure`; absent on
`exec`). The agent writes the `exec` event from the request when the command
starts; the SFTP server sends the others to the agent on its own pipe, and an
event that fails validation ends the channel. `path` and `target` are at most
4 KiB: bytes that are not valid UTF-8, control characters and the backslash are
written as `\xNN`, and a longer name is cut and ends with `...(truncated)`. An
`sftp` channel's recording holds its `f` events only, never the protocol bytes
it carries. Players skip codes they do not know, as asciicast v3 requires. A
segment holds whole lines and is cut at 10 s or 256 KiB of plaintext,
whichever comes first.
Each recording has a random 32-byte DEK, wrapped once with HPKE (ML-KEM-768 with
X25519, HKDF-SHA256, ChaCha20-Poly1305, info `localport-recording-v1` followed
by the id) to the team recording public key; the result is `wrapped_dek`. A
segment object is:

| Bytes | Meaning |
| ----- | ------- |
| 1 | version, `1` |
| 1 | codec: `0` the payload is the plaintext as is, `1` raw deflate of it (level 6, used only when smaller) |
| rest | ChaCha20-Poly1305 ciphertext and tag under the DEK of the padded payload |

The padded payload is the payload's length (`uint32` big-endian), the
payload, then zero bytes up to Padme(4 + payload length) bytes (Nikitin et
al., "Reducing Metadata Leakage from Encrypted Files and Communication with
PURBs", 2019): with `E = floor(log2 L)` and `S = floor(log2 E) + 1`, `L` is
rounded up to a multiple of `2^(E - S)`, so storage sees the size class of a
segment, not its exact compressed size, at most 12% larger. A reader refuses
another version, a length past the padded payload, a padded size other than
Padme(4 + length), and non-zero padding. The largest object, a 256 KiB
payload, is 270354 bytes.

The nonce is the segment index as a 96-bit big-endian integer, and the AAD is
`id || index (uint32 BE) || final (1 byte) || version || codec`. Only the last
segment has `final` 1; a recording that ends with nothing buffered seals an
empty final segment (22 bytes). A recording holds at most 2^32 - 1 segments; the
agent seals none past that. `h_i` is SHA-256 of object `i`; the chain is
`chain_0 = SHA-256(h_0)` and `chain_i = SHA-256(chain_{i-1} || h_i)`. The agent
clears its DEK buffer after the final segment is sealed or the recording is
discarded. Copies inside the cipher state and those the Go runtime makes are not
cleared and stay in process memory until the runtime reuses it.

Signatures: `lp(x)` is a `uint32` big-endian length then `x`. The agent signs
SHA-256 of these messages with the key of the device certificate the carrying
session mux presented, as ASN.1 DER in unpadded base64url:

- open:
  `lp("localport-recording-open-v1") || lp(id) || lp(session_id) || lp(SHA-256(wrapped_dek)) || lp(key_sha256)`
- failed open:
  `lp("localport-recording-open-failed-v1") || lp(id) || lp(session_id) || lp(key_sha256) || lp(reason)`,
  `key_sha256` being the hash the admitting certificate names
- complete:
  `lp("localport-recording-complete-v1") || lp(id) || lp(SHA-256(wrapped_dek)) || segments (uint32 BE) || lp(final_hash) || ended_at (uint64 BE, Unix seconds) || incomplete (1 byte) || final (1 byte) || lp(reason)`

Test vectors, pinned by the agent (`internal/recording/sealer_test.go`
`TestDigestGoldenVectors`) and by the control plane's tests. Inputs: id
`0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b`, session_id
`0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a60`, wrapped_dek the 100 bytes `0x00..0x63`,
key_sha256 32 bytes `0xaa`, ended_at 1767225600.

| Message | Fields | SHA-256 (hex) |
|---|---|---|
| open | as above | `35157a94d6174ca17a8a378707eddc2b9036c18b292f5a2264429259fde870e8` |
| failed open | reason `spool_full` | `a307228e2e7c2275b8773203aeafef41f8c97adf675c3ad565762de0d2c72ff9` |
| complete | segments 3, final_hash 32 bytes `0x11`, incomplete 1, final 0, reason `spool_full` | `92888520be1ffa46e439c6bd69fe2f649229a2fd30069502ca2d3a620dce86a9` |
| complete | segments 0, empty final_hash, incomplete 0, final 0, empty reason | `13f8d36b55dfc5860e976202b9cc377f9be382876974a2bbd5621c2db827109f` |
| chain | `h_0` = SHA-256(`0x00`), `h_1` = SHA-256(`0x01`): `chain_1` | `9b7558cb7f9026dd06976425c566b059852482d41d70b9be604842e13bb87320` |

The spool and memory hold only unsigned fields; every open and complete is
signed when it is sent, so a renewed certificate signs on the next mux.

Wire: each request is one stream on the session mux, every one with header
`Localport-Recording-Id` (the canonical 36-character UUID). JSON byte fields
are unpadded base64url.

| Request | Body | `200` answer |
| ------- | ---- | ------------ |
| `POST /v1/recording/open` | `{"wrapped_dek","signature","certificate","session_id","request_signature","issued_unix"}` (`session_id` the canonical UUID of the stream the connection runs on, a resume stream's after a resume; only an open while the mux carries that stream can create the recording, a later one reopens it and a missing recording is `recording_not_found`) | `{"status","segments","chain","receipt"}`: the receipt states the segments the server holds and its chain over them (empty with 0 segments) |
| `POST /v1/recording/open`, header `Localport-Recording-Failed: <reason>` (a failed open: `spool_full`, `disk_low` or `recording_failed`) | `{"wrapped_dek":"","signature","certificate","session_id","request_signature","issued_unix"}`, signed over the failed open digest | `{"status","segments","receipt"}`, the receipt's final flag set; moves a recording that never started to `incomplete` with the reason, creating it when it does not exist and the session is attested; a repeat answers `200`, any other recording state `recording_closed` |
| `PUT /v1/recording/segment`, headers `Localport-Segment-Index` (decimal, no sign or leading zeros), `Localport-Segment-Sha256` (unpadded base64url of `h_i`), `Localport-Request-Signature` (unpadded base64url) and `Localport-Request-Issued` (decimal Unix seconds) | the segment object, 22 to 270354 bytes | `{"status","segments","receipt"}`; a segment already stored answers `200` like a fresh one |
| `POST /v1/recording/complete` | `{"segments","final_hash","ended_at","incomplete","final","reason","signature","request_signature","issued_unix"}` | `{"status","segments","receipt"}`, the receipt's final flag set |

Request signatures and signed answers: every attempt of every request carries
a fresh `request_signature`, the device key's ECDSA P-256 ASN.1 signature over
the SHA-256 of a `localport recording-request v1` document (see "Team signing
root" for the encoding): team the device's team, subject the recording id,
issued `issued_unix`, expires issued + 300, payload `field(op)` then the op's
fields:

- `open`: `field(session_id) field(wrapped_dek) field(certificate) field(proof_signature)`
- `failed_open`: `field(session_id) field(reason) field(proof_signature)`
- `segment`: `u32(index) u32(size) field(sha256)`
- `complete`: `u32(segments) field(final_hash) i64(ended_at) u8(incomplete) u8(final) field(reason) field(proof_signature)`

`proof_signature` is the raw bytes of the request's `signature` field; the
document is never sent, both sides build it. The control plane checks it
before it reads or writes the recording, then signs every answer with a team
receipt key listed in the device's key set, as `receipt` on a `200` and
`refusal` beside `code` on a refusal: `{ "document", "signature", "kid" }`.
A `localport recording-receipt v1` document has payload `field(request)
u32(segments) field(chain) u8(final)`, a `localport recording-refusal v1`
document `field(request) field(code) u32(index) u32(retry_after)`; `request`
is the SHA-256 of that attempt's request signature bytes, `index` the segment
index of a segment request and 0 otherwise, `retry_after` the wait in seconds
(0 when none), and both name the recording id as subject
(`internal/recording/answer.go`). The agent acts on an answer only when it
verifies under a receipt key of the stored set, names the recording, binds
that attempt's request signature and, for a receipt, carries the operation's
final flag (set on a complete and a failed open). An answer signed by a kid
the stored set does not list waits up to 3 seconds for a key fetch and is
verified once more against the fetched set. Anything else, every
refusal the edge decides included, is no answer: a `200` without a valid
receipt is a transport failure, and a refusal without a valid signed refusal
only delays the retry by the normal backoff. A segment receipt
is acted on only when its count is the segment's index plus one and its chain
equals the local chain over the segments up to it; a complete receipt only
when its count and chain equal the completion's `segments` and `final_hash`.
A receipt that differs is logged, deletes nothing, and delivery repeats `open`
to learn the server's state.

Every open a live channel or forwards start sends, normal or failed, carries
`Localport-Recording-Session` (the session's canonical UUID) and
`Localport-Session-Channels` (decimal, the recorded starts of that stream so
far, this one included, counted before the start is attempted and from zero on
each resume stream). The edge reads both before it takes a stream slot, so a
`recording_busy` refusal still counts. An open of
a spooled entry after an agent restart carries neither.

Each recorded start reports its outcome: one open, and one failed open when the
start fails before or after that open. A failed open never delays the channel.
It is queued in memory (at most 64, the oldest dropped), kept across a mux loss,
retried with backoff from 1 s to 30 s on `recording_busy`,
`recording_unavailable`, an unsigned refusal, a transport failure or no mux,
ended by any other signed refusal, and dropped 10 minutes after queuing.

seconds on `429` and `503` only (5 on a `503` without one).

- A signed refusal counts with its signed code and signed `retry_after`. The
  agent never reads the JSON `retry_after`, which the edge could set. It caps
  the signed value at 60 s as a backoff floor, 24 h as a quota wait and 30 s
  as a failed-open floor. The table below applies to signed refusals.
- An unsigned refusal counts only with a known code at that code's status,
  backs off with no floor and keeps the entry. Anything else, `408`
  included, is a transport failure.
- Each request, the wait for its stream slot included, has a deadline of
  30 s plus its body length at 64 KiB/s; past it the request is a transport
  failure.


| Status | Code | Agent |
| ------ | ---- | ----- |
| 400 | `recording_bad_request` | drops the entry, error log |
| 401 | `recording_proof_invalid` | drops the entry, error log |
| 404 | `recording_not_found` | drops the entry |
| 409 | `recording_out_of_order` | repeats `open` to learn `segments`, drops what the server holds, resumes from there, never skipping an index |
| 409 | `recording_mismatch`, `recording_conflict` | drops the entry, error log |
| 410 | `recording_closed` | drops the entry |
| 413 | `recording_limit` | drops the entry |
| 429 | `recording_quota` | waits the signed `retry_after` (at most 24 h) plus 0 to 15 minutes of jitter, keeps the spool |
| 502 | `recording_storage` | backoff |
| 503 | `recording_busy`, `recording_unavailable` | backoff with the signed `retry_after` (at most 60 s) as the floor |

Backoff is full jitter from 1 s to 60 s and also covers transport failures and a
missing session mux; an entry that found no session mux is retried at once, with
its backoff reset, when the device's session mux comes up. Per mux the agent
sends at most 2 segment requests (spool drain uses at most 1, so a live segment
always has a stream), 1 open and 1 complete or failed open, and per recording at
most one segment at a time, in index order. A drop on a server refusal is logged
with the refusal's code, and a drop on a chain mismatch with
`recording_mismatch`; a local drop (device no longer configured, nothing
accepted for 24 h, a server count the agent cannot resync to) is logged without
a code.

Delivery and spool: each sealed segment is sent at once. A segment not
acknowledged within 5 s, or sealed while no session mux is up, is written to the
spool; an acknowledged segment never is. A session holds at most 1 MiB of
unacknowledged segments in memory. The spool is `recordings/` in the agent
state directory (see [Agent state](#agent-state)), directories 0700 and files 0600, each written
to a unique temporary file, fsynced and renamed: `<id>/meta.json` (device
identifier, `wrapped_dek`, key hash, policy, counters, chain, the segment
object version as `object_version`, and the complete fields once known) and
`<id>/<index>.seg`. At restart an entry whose `object_version` is absent or
not `2` is dropped and logged. `meta.json` is written before the
open and before the first output, so a crash leaves an entry to complete. The
final segment is always spooled and named in `meta.json` before it can be sent,
so a crash after its delivery still completes the recording as final. At
restart a segment file at the sealed count, written just before a crash, is
adopted, with each contiguous one after it. The spool holds at most 32 MiB
per agent across every device and recording,
`meta.json` files included. Each recording counts the largest `meta.json` it can
reach (its complete fields included) plus the space of each segment hash it
accepted, so a recording's `meta.json` writes always fit once the recording
exists. A new recording, a segment write, and a segment whose hash does not fit
are refused when they would pass the cap. A segment write is also refused when
the spool's filesystem has under 64 MiB free. A segment write that finds the
filesystem or the user's quota full counts as `disk_low`. A spooled segment is
checked against its persisted hash when it is read back for upload; a file that
is missing, unreadable, over the largest segment object or does not match is a
lost segment, never retried: the recording completes `incomplete` at the
acknowledged count. An entry whose device is no longer in the local config is
dropped, and so is one with no accepted request for 24 h, counted from its last
accepted request or, for an entry resumed after a restart, from that start when
it is later.

After a restart the agent resumes every entry: it repeats `open` (idempotent)
to learn the server's `segments` and `chain` and sends the spooled segments
from that count upward. When the server's count is at most the persisted
sealed count, the agent checks that the count is at least its last persisted
acknowledged count and that the server's chain matches the hashes it holds
for that range, then resumes delivery at that count; a failed check drops the
entry. When the server's count is above the persisted sealed count (segments
delivered from memory whose hashes the crash lost), the agent takes the
server's `segments` and `chain` without a chain check and completes there;
an entry that already holds its complete fields, or a server chain that is
not 32 bytes, is dropped. When the lowest spooled index is above the server's
count, it completes at that count and drops the rest. A restart completion
attests the server's chain at restart, not the origin of every segment;
segment content stays authenticated by the AEAD. An entry without a complete
body is completed with `incomplete` true, `final` false and reason
`agent_restart`.

Policies:

- Best effort: the channel's open is sent before its helper starts, within 5 s;
  when it fails the channel runs unrecorded and no spool entry stays. When the
  spool has no room for a segment's hash, or memory is full and the spool
  refuses the segment, recording stops (indices stay contiguous), the recording
  completes `incomplete` with reason `spool_full` or `disk_low`, and the session
  continues. When the recorder's queue (512 KiB of output not yet sealed) is
  full, recording stops the same way with reason `recording_failed`; terminal
  output never waits for it. An agent without a recording uploader, or whose
  spool has no room for a new recording, runs the session unrecorded.
- Strict: the channel's open is sent before its helper starts, within 5 s.
  Any failure, a missing uploader or no spool room for a new recording
  refuses that channel (`recording_unavailable`) and spawns nothing; other
  channels are unaffected. When the spool has no room for a segment's hash,
  or memory is full and the spool
  refuses the segment, the agent seals what it has, completes `incomplete`
  with reason `recording_failed` and ends that channel with
  `recording_failed`. When the recorder's queue is full, terminal output waits
  for space at most 5 s (less when the channel ends first), then the recording
  and the channel end the same way. A Strict channel whose mux drops keeps
  running while the spool accepts.

Every channel end seals a final segment (the `x` event when the helper
exited) and completes with `incomplete` false unless recording stopped. The
channel's end waits at most 3 s for the final segment to reach the uploader;
past that it ends without it, and the recording completes `incomplete` with
reason `recording_failed` once the stalled handoff returns. A connection
refused for its recording key, or a channel refused because its Strict
recording did not open, is worth one fresh certificate.

## Clipboard notices

Each clipboard transfer decision on a desktop connection is reported to the
edge, which records it in the team's access log; the text itself is never
sent. A decision is:

- `vnc`: every ClientCutText (`paste`) and ServerCutText (`copy`), with its
  length: `allowed`, `denied_policy` when the certificate does not allow the
  direction, `denied_size` past 1 MiB.
- `rdp`: every Format Data Response the requester was owed (`copy` from the
  server, `paste` from the client), with its data length: `allowed`,
  `denied_policy`, `denied_size` past 1 MiB (also when discarded past the
  reassembly bound); every Format Data Request the agent answers itself,
  length 0: `denied_policy` for a refused direction, `denied_format` for a
  format the agent did not forward; every File Contents Request, length 0:
  `denied_format`. A responder's own `CB_RESPONSE_FAIL` is not a decision.

The agent queues notices per device (at most 1,024) and sends them on the
device's session mux as `POST /v1/clipboard`, one request at a time, when 64
are queued or 2 s after the last attempt. The body is JSON:

```json
{"notices": [{"id": "<UUIDv7>", "session_id": "<UUID>", "kind": "rdp",
  "direction": "copy", "outcome": "allowed", "bytes": 1229, "time": 1790000000000}]}
```

- `id`: a version 7 UUID the agent mints when it queues the notice, in queue
  order (a 12-bit per-millisecond sequence keeps ids increasing, also when
  the clock steps back). A notice sent again with the same id is recorded
  once, and no device can name another device's entry.
- `session_id`: the canonical UUID of the stream the connection runs on now
  (a resume stream's after a resume), as a recording's `session_id`.
- `kind`: `vnc` or `rdp`; `direction`: `copy` or `paste`; `outcome`:
  `allowed`, `denied_policy`, `denied_size` or `denied_format`; `bytes`: the
  text size the decision was about; `time`: the decision time in Unix
  milliseconds.
- `dropped`: on a count notice only, which has no `direction`, `outcome` or
  `bytes`: how many decisions of that session a full queue refused. Counts
  travel after the notice that empties the queue, so their ids are newer.

At most 64 notices per batch. The edge answers `204` once it read the batch,
whatever each notice's fate; `400` for a malformed batch or one over 64,
which the agent drops, as it drops a batch answered `404` (an edge without
the route); `408` for a body that did not arrive in time and `503` while
another batch of the mux is in flight, both sent again. A batch that was not
answered `204`, `400` or `404` is sent again unchanged before any later
notice. When the session mux stops, after its sessions ended and before its
conn closes, the agent sends what the device has queued, bounded by 2 s.

The edge records a notice when its session is live on that mux, or ended on
the device within the last 10 minutes on that edge, and is a desktop session
of the notice's `kind`; its time is clamped to between 1 minute before the
session's admission and 1 minute after the edge clock. A notice not newer
than the last one the edge counted for its session (a batch sent again) is
ignored. Any other notice is dropped and counted in the edge log. Notices are
lost when the agent exits before sending them, when the flush at mux stop
passes its bound, and when they reach the edge more than 10 minutes after the
session ended, at another edge, or after an edge restart.

## Launcher monitor

The device keys of the system store are held by the session launcher, which
runs as root (on Windows the LocalSystem service), never by the device
service. `localport-session launcher` opens the system store
(`launcher.Server.Holder`, a `launcher.StoreHolder`) and serves monitor
connections (`internal/launcher/monitor*.go`): it signs with the
devices' keys, producing a signature only for an input whose framing it
checked and no other. It runs each watched device's identity lifecycle
itself (`internal/launcher/storeholder.go`): renewal and key set
refresh over its own HTTPS to the API URL the credential records, with the
key fetch and renewal proofs, the next key and its request made in the
launcher, and each answer verified before it is written. The device service
performs every other network call (edge, sessions, recording uploads) and
reaches the keys only through these connections (`internal/cli/run.go`
`deviceCustody`). A run that may open its store itself (an unprivileged run,
an Administrator's foreground run on Windows) serves the same monitor over
its own store in process (`launcher.ServeInProcess`), and a root foreground
run on Linux or macOS starts its own launcher, which serves it to the
agent-account child through a broker (below), so the agent has one code path.
An unprivileged run on Linux or macOS also starts its helpers in process
(`InProcess.ServeStarts`): each start takes the launcher request path,
checked against the contexts this monitor admitted and the user's device
config, and its helper is the CLI itself, `localport __session helper`, with
the session channel on descriptor 3 and the control socket on descriptor 4.
That helper runs terminal, exec and sftp sessions as the running user only
(`sessionhelper.RunOwnUID`): another login answers `account_refused`, another
kind `unsupported_kind`; it opens no PAM session, writes no utmp and changes
no identity. Such a run admits terminal, ssh and files certificates only of
the device's owner: the subject extension's `user_id` must equal the single
RFC 4519 `uid` attribute (0.9.2342.19200300.100.1.1) in the current device
certificate's Subject, which the server sets to the user whose join token
enrolled the device and drops at a renewal after that user left the team. A
certificate of another user is refused (`not_owner`), and every certificate
when the device certificate names no single owner (`no_owner`); the client
reads the code in the finish reply (see
[Resumable connections](#resumable-connections)).

Every launcher connection, on the socket, the pipe or through a broker
`connect`, must send its request within 5 s; at most 256 connections wait for
their request at once per launcher, and one past that is refused
`pending_limit` at once (logged with AG183), which the agent treats as the
launcher being unavailable. A broker `connect` or `monitor` request whose
connection the launcher cannot make (a descriptor or memory limit) is
refused `internal` and logged; the broker keeps serving. A session that runs as the session account is
refused `session_account_unsafe` when that account fails its shape check
(AG147, checked at each such start). On a Linux or macOS host install whose
launcher loads libpam, every session is refused `pam_service_missing` (logged
with AG185) when the PAM service it runs is not defined: `localport`, or on
macOS `localport-session-account` for the session account; Linux looks in
`/etc/pam.d`, `/usr/lib/pam.d`, then `/etc/pam.conf` as Linux-PAM does,
macOS in `/etc/pam.d` only. On a host install whose host has a PAM
configuration (those places) but whose launcher cannot load libpam, every
session is refused `pam_unavailable` (logged with AG191) instead, so no
session skips the host's PAM policy; a host without a PAM configuration
(OpenWrt, BusyBox, Alpine without PAM) runs sessions with the no-PAM checks.
Only a path that does not exist counts as absent: when one of those places
exists but cannot be looked up or read (permission denied, a symbolic link
loop), every session is refused `pam_config_unreadable` (logged with
AG195). The agent sends these refusals to the client as `kind_unavailable`.
Host mode opens the host's own service and is not checked; its helper
refuses the session (`host_login_unavailable`) when the host has a PAM
configuration and no host build loads with the host's libpam, or its PAM
configuration cannot be read, and its probe reports `pam_unavailable` or
`pam_config_unreadable`.

A monitor connection opens on the launcher socket (Unix) or pipe (Windows)
with a launcher request of kind `monitor`, under the same peer check as every
launcher request (the agent account's uid, or the device service's SID). The
launcher answers `monitoring`, or refuses `monitor_limit` past 259 open
monitor connections (one per connection context and the device service's
3 purpose connections) and `unsupported_kind` when it holds no keys. The connection then
carries one request and one reply at a time, each a 4-byte big-endian length
and a JSON object of at most 2 MiB, checked before the body is read. Each
field has its own cap: a field the launcher signs over at most 4 KiB, a
watch at most 64 devices.

A request carries `v` (2) and exactly one operation; a request of another
version is refused `version_mismatch` and ends the connection, and the agent
reports a refused version the same way. Binary fields are
base64. A key is named by the SHA-256 of its certificate's
SubjectPublicKeyInfo and must be the current or the pending credential's.

| Operation | Fields | Launcher check | Reply |
|---|---|---|---|
| `open_context` | `key` | at most 1 open or expired per connection and 256 open per launcher (`context_limit`) | `context` |
| `logon` | `context`, then the password as a raw trailer (4-byte big-endian length, 1 to 256 bytes) | Windows; an admitted context without a token; logs on the certificate's login (`account_refused` when Windows refuses it; `unsupported_kind` on Unix) | empty |
| `end_context` | `context` | open or expired | empty |
| `tls` | `key`, `content`, `hash` | 64 spaces, `TLS 1.3, client CertificateVerify`, a zero byte, then 32 or 48 bytes; `hash` SHA-256 | ECDSA signature over SHA-256(`content`) |
| `host` | `context`, `data` | after the context's admission; 32 bytes; the first is latched as the SSH session id, later ones (rekeys) are signed while the context is open, with no rate bound | SSH signature |
| `hello_reply` | `context`, `client`, `agent_key`, `handle` | once per context; `client` a hello of prelude version 1 within 16 KiB; 32-byte key, 16-byte handle | SSH signature over the hello reply's transcript, and `nonce`, the reply's nonce the launcher draws |
| `admit` | `context`, `finish`, `serial` | once per context, after its hello reply; `finish` at most 4 KiB, the client's finish signature over the transcript of the reply this context signed, verified with the hello certificate's key; the certificate signed by a held CA key, naming this device's prefix and key, with the edge's `serial`, valid at the launcher's clock, and its options checked as userauth checks them (`admission_refused`, its detail logged) | `admitted`, the admission name helper starts carry as `context` |
| `resume_reply` | `context`, `client`, `agent_key` | after the context's first host signature; `client` a resume naming the context's handle; 32-byte key | SSH signature over the resume reply's transcript |
| `recording_open`, `recording_open_failed`, `recording_complete` | `key` and the digest's fields | canonical UUID ids, 32-byte key hash, final hash of 0 or 32 bytes, reason of at most 256 bytes | signature over the digest |
| `recording_request` | `key`, `id`, `op` and that operation's fields only | as above, per `op` (`open`, `failed_open`, `segment`, `complete`) | signature over the request document for the key's team at the launcher's second, and `issued` |
| `material` | `device` | a stored device credential | `material` |
| `promote` | `device`, `serial` | serial of 1 to 64 bytes, the pending credential's (`no_pending`, `pending_changed`) | `material` |
| `hint` | `device`, `kids` | at most 256 kids | `material`, and `added` when the held key set took a hint |
| `renew_pending` | `device`, `serial` | the pending credential's serial (`no_pending`, `pending_changed`) | empty; the launcher renews from the pending key of the latest serial asked for, one such run per device at a time (below) |
| `refresh_keys` | `device` | a stored device credential | `fetch` (`instance`, `number`), the fetch to wait for: the one started or joined, the last one ended within 5 minutes of the last start or while no watch serves the device's sessions; empty when the device had no fetch in this launcher |
| `watch` | `devices`: each `device`, `version` (at most 32 bytes, empty for none) and `sessions` | at most 64 devices; replaces the connection's earlier watch | `watched`: each changed device's `device`, `version` and `material`, empty after 25 s with no change; an answer carries only the changed devices that fit one monitor message, and the rest are answered at the next watch; a watch of no device answers empty at once; a device with no stored device credential is left out (no renewal or key refresh starts for it, it is never answered), and a credential removed under a watch ends its renewals and key refresh until a watch names it again with a credential |

The store requests name a device credential as `<team>/device/<tunnel>.<prefix>`;
`material`, `promote` and `hint` answer with its public material after the
request: `current` and, when a renewal is pending, `pending` (each `meta` and
`cert_pem`), `keys`, the held key set's public parts (`version`, `ca`,
`receipt`, `recording`, `hinted`), and the launcher's lifecycle state:
`fetching` while a key set fetch runs, `fetched` (`instance`, `number`: the
launcher's random instance id and its last ended key set fetch of the
device, number 0 before the first), `refused` (the last definitive renewal
refusal: `status`, `code`, `message`) and `removed` (a removal refusal, SE018
or SE041, with the refused `serial`), and `generation` (`epoch`, 32 hex
digits, and `count`: the identity store generation the launcher read before
the material, absent when the store has no readable generation file). The
agent drops a reply older than the material it holds: one whose `fetched`
has the same `instance` and a lower `number`, or whose `generation` has the
same `epoch` and a lower `count`; a reply of another epoch (the store was
purged) or without a generation is taken. A refusal is reported while the serial
it refused is the device's current or pending one, until a renewal lands; a
re-enrolled or replaced credential reports none. No request
carries a control plane answer, and no store request waits on a lock: each
takes it without blocking and answers its code at once (`store_busy` while a
purge holds the store, `renewal_in_progress` while a renewal holds the
credential).

A device's lifecycle runs while a monitor connection's latest `watch` names
it, so one serving agent drives one renewer and the launcher renews no device
no agent serves. The launcher renews on the schedule the credential's
`renew_after` sets, and, with `sessions`, refreshes the key set every
6 hours, on `refresh_keys` and after a hint. It checks a renewal answer (the
certificate names the same credential, carries the renewal's next key and a
renewal time, and its `localport device-cert v1` document verifies against
the device's pinned root and signs that certificate) and a key set answer
(verified against the pinned root and the fetch's nonce) before it writes;
an answer that does not verify writes nothing. A renewal refused with SE018
or SE041 deletes nothing; the device's renewals then wait 5 minutes doubling
to 1 hour, counted from the last renewal that landed, and its material
carries `removed`. The refusals and the removal backoff outlive the watch:
a lifecycle started again waits out the backoff left, so a device restored in
the dashboard renews when its backoff ends, at most 1 hour, as soon as a
`renew_pending` renewal of it lands, or at once after a launcher restart,
which starts every device without a refusal. A
`renew_pending` is an explicit request and runs during a removal backoff;
when another renewal of the device holds its lock it waits for that renewal
to end (one this launcher began) or retries every minute (another process's),
at most 3 minutes in all, then renews the latest serial asked for while it is
still the pending one. The agent's wait after `refresh_keys` ends at a
material whose `fetched` has the same `instance` and a `number` at least the
one named; the agent ignores a material of the same instance with a lower
`fetched` than the one it holds, so a reply read before a fetch ended never
rolls its key set back. A watch's `version` is the
SHA-256 of the device's material in its JSON encoding without `generation`,
so a store write that leaves the material as it was is not a change; the launcher answers
at once when it differs, else at its next own write or lifecycle change, else
empty after 25 s, so a write by another process (the root CLI) is seen at the
next answer. The watch's end (its connection's close, or a watch that no
longer names the device, an empty one included) stops the device's
lifecycle. While a watch waits the agent sends nothing on its connection:
the launcher reads it to see the agent's close at once, and a byte it sends
before the answer ends the connection.

The device service keeps its monitor connections apart by purpose. One store
connection carries `material`, `promote`, `hint`, `renew_pending` and
`refresh_keys`; one watch connection carries the `watch` long poll, its
reply allowed 25 s more than the usual 5 s; one signing connection carries
TLS and recording signatures. Each connection context has a monitor
connection of its own, opened with the context and closed after its
`end_context`, as OpenSSH runs one monitor per connection. A signature
never waits behind a store request, a watch or another connection's
request (a `logon`, whose reply is allowed 30 s).

A prelude reply the launcher signs has status 0 and, for a hello, the
context's host key. A refused request gets `refused` with a code
(`bad_input`, `key_unknown`, `context_limit`, `context_ended`, `admission_refused`, `account_refused`,
`renewal_in_progress`, `store_busy`, `no_pending`, `pending_changed`,
`credential_replaced`, `store_refused`, `internal`) and the connection stays.
A request that does not decode, names no operation, an unknown one or
several, exceeds 2 MiB, or comes out of sequence (a context
neither open nor expired, a second hello reply, an `admit` before the hello
reply or a second one, a host signature before admission, a
resume reply before the first host signature, a `logon` before admission or
after a token, a `logon` whose trailer is missing or out of range) ends the connection without a
reply; a request of another `v` ends it after a `version_mismatch` refusal.

A context ends at the agent's `end_context`, when it is not admitted within
10 s of its open or of its hello reply's nonce (the prelude timeout), when its
connection closes, or at launcher shutdown,
which closes new monitor connections without a reply, closes the open ones
and returns once each has finished its request in flight, waiting at most
5 s. A context the 10 s timeout ended is
expired: each request on it is refused `context_ended`, and it keeps its place
in the per-connection limit until the agent's `end_context` for it. A
context's end closes its logon token. The agent
ends every context it opened exactly once; a request on a context it ended is
out of sequence.

A renewal holds its device's renewal lock inside the launcher from the next
key's generation until its answer is stored or the request fails, bounded by
the HTTP request timeout; renewals of different devices are independent, and
launcher shutdown releases every lock.

A root foreground run on Linux or macOS (`up --foreground`, root `run`)
needs no installed launcher. The root CLI checks the session launcher beside
its executable (`localport-session` on Linux, the `Localport.app` executable
after its code signature check on macOS; missing is AG167 or AG014, before
`up` spends a token) and starts it as the run's own launcher,
`localport-session launcher --broker`: as root, in its own session, with no
environment and the parent end of a Unix socketpair, the broker, as
descriptor 3. That launcher opens the system store, holds the keys, admits
the run's connections and starts their helpers, as the installed launcher
does for the service; the CLI passes the child end to its agent-account
child as descriptor 5 (after the control socket 3 and run.lock 4). The
inherited socket is the trust: broker requests have no peer check. On the
broker the child sends launcher requests of two kinds, one answer each:

- `monitor`: answered `monitoring` with the child's end of a fresh
  socketpair attached (SCM_RIGHTS), the launcher serving the monitor on the
  other end under the same limit of 259 monitor connections (one per
  connection context and 3 for the device service), or refused `monitor_limit`
  with no descriptor.
- `connect`: answered `connected` with the child's end of a fresh socketpair
  attached, on which the child sends one launcher request as on the
  launcher socket: a helper start (terminal, exec, sftp, forward), checked
  against this launcher's own connection contexts, `probe`, or `status`, the
  run's status publication (below). `monitor` on it is refused
  `unsupported_kind`; no launcher socket accepts `connect` (`bad_request`).

After an answer that carries a descriptor the child sends one `ack`
request on the broker, and the launcher keeps its own copy of that
descriptor until the `ack` arrives (within 5 s). The macOS kernel's Unix
socket garbage collector flushes the receive buffer of a socket whose only
references are in flight, so a launcher that closed its copy at once could
leave the child reading end of file on the connection it received. A missing `ack`, or any other request in its place,
ends the broker.

The status endpoint (`/run/localport/status.sock`, `/var/run/localport/status.sock`
on macOS) belongs to the installed launcher whenever the device service is
installed under the service manager, whether or not it runs. The run's
launcher decides this in the background while it already serves the broker,
since the install check waits on the service manager; a brokered `status`
waits for the decision up to 5 s and is refused `status_pending` past it,
which the child retries. Installed: the run's launcher serves no endpoint,
refuses a brokered `status` with `status_elsewhere`, and the child publishes
to the installed launcher over its socket. With none installed (or no
supported service manager), the run's launcher binds the endpoint as the
installed one does (root and the status group, 0660, in a root:root 0755
directory), replacing a socket a crashed run left there (run.lock excludes a
second run), takes the child's brokered `status` publication, and at its end
removes the socket only while the path still holds the inode it bound; a
decision that ends after the run ended binds nothing. A failed decision (the
status group, the agent account, the service manager query or the bind) is
logged and refuses a brokered `status` with `status_unavailable`, the cause
in the reply's messages; the child then stops publishing for the run and
logs it with AG184. Sessions are served either way. Each status
reader gets one reply: a 2-byte big-endian version (1), a 2-byte big-endian
facts length, the facts as JSON (`probe`: PAM, macOS Full Disk Access,
Windows S4U, and `refusals`, a list of `{code, scope, detail}` naming what
refuses sessions when the probe ran: `pam_service_missing` per missing PAM
service (`scope` `all` when one service serves every session, else `login`
for `localport` and `session_account` for macOS
`localport-session-account`), `pam_unavailable` or `pam_config_unreadable`
(`scope` `all`) in place of those, and `session_account_unsafe` for an unsafe
session account (`scope` `session_account`), each detail the coded error
with its remedy, which `localport status` prints with the sessions it
refuses; `checked_at`; only to root and the agent account, length 0
otherwise), then the latest document. The launcher takes its facts at start,
on a Full Disk Access change and every 60 s; a read never probes, except
that on macOS each reply with facts reads Full Disk Access once, so a grant
or revocation shows at the next read. On
Windows an elevated Administrator's foreground run creates the status pipe
as its first instance (owner Administrators; SYSTEM and Administrators may
create further instances, the device service only connect) and serves its
own facts, only while the device service is not installed; when it is
installed, or another server already holds the pipe name (logged as a
warning naming the pipe), the run publishes to that pipe through its publish
operation, which accepts only SYSTEM, Administrators and the device service
account. The installed launcher retries its own listen (1 s doubling to
1 min, each failure logged) while another server holds the name, so it
serves the status pipe once that run ends.

Any other request, or one with a descriptor attached, is refused
`bad_request` and ends the broker. The child bounds each exchange at 5 s and
closes the broker when one fails or times out: the launcher then ends as at
the child's exit (below), and the CLI parent ends the run with AG172. A child
whose descriptor 5 is not a Unix
stream socket stops with AG039. The child's exit closes the broker, which
ends the launcher's monitor (every context ends `monitor_closed`) and the
launcher; started helpers run on. The CLI waits 5 s for it, then kills it. A
launcher that exits on its own (an error, a signal) while the child serves
stops the child, and the run fails with AG172.

The `agent-host` image (`packaging/host/Dockerfile`, `LOCALPORT_HOST_MODE=1`)
runs this root foreground path in a privileged container that shares the
host's PID and network namespaces (`internal/hostmode`). Before `up` or `run`
reads a token or a config, and again when the launcher starts, a preflight
refuses a user namespace (AG173), a container without the host's PID or
network namespace (AG174), missing capabilities (AG175), an image account id
that a host account, group or process uses (AG176), a host file it cannot
read (AG178) and a host with PAM but no PAM service for sessions (AG179). The
launcher and the agent-account child stay in the container's mount
namespace; the launcher refuses a `session_account` start
(`login_not_enabled`), which device validation already refuses (AG177). Each
helper the launcher starts gets `LOCALPORT_HOST_SESSION=1`, the resolved
host PAM service, `LOCALPORT_HOST_BUILDS`, the number of host build
descriptors it passes from descriptor 5 on, and `LOCALPORT_HOST_AGENT_UID`,
the agent account's uid, in its environment. The agent account exists only in
the container, so the helper refuses a login with that uid by number rather
than by resolving the account's name on the host. The helper is
the image's static `localport-session`: a constructor that runs before the Go
runtime opens every `/proc/1/ns/*` descriptor, clears `PR_SET_DUMPABLE` and
enters PID 1's mount, UTS and IPC namespaces. The helper then takes exactly
that many build descriptors, finds the host's dynamic loader (the
`PT_INTERP` of the host's PID 1 executable, else of `/bin/sh`), and runs the
first of the image's host-install builds made for that loader (the same
loader file name, in whatever directory the host keeps it) that the host's
loader loads, by invoking the loader with the build's descriptor as its
program (ld.so(8) direct invocation). A build loads when the loader, run with
only `LD_BIND_NOW=1` in its environment so every symbol binds at load, runs
it as `<loader> /proc/self/fd/N load-check` and the build prints the
load-check marker and exits 0 within 1 s; the host's search path, cache and
libraries decide. The marker also says whether the build loaded the host's
`libpam.so.0` (every build loads libpam at run time and runs without PAM
where it is absent). The launcher's `session_auth` probe runs the same check
chrooted to `/proc/1/root` and answers `pam` only for a host with a PAM
configuration whose build loaded libpam. That build
serves the session as on a host install, with the host's NSS, PAM service,
utmp and login shell; it keeps its own descriptor and re-executes itself
through the same loader. A host with no dynamic loader or no matching build,
no build its loader loads, a malformed build count
or a closed build descriptor, an invalid host PAM service name, or a failed
exec of the loader refuses the start `host_login_unavailable`. The probe answers `pam` or
`no_pam` for the host, so `session_auth` describes the host.

Every Linux launcher starts its helper from its own image (`/proc/self/exe`),
so an upgrade that replaces the files leaves running launchers consistent.
macOS has no equivalent: a launcher records its helper file's device and
inode when it begins serving and refuses a helper start `binary_replaced`
(agent side AG180; the client reads `kind_unavailable`) once another file is
at that path, until the upgrade step or the foreground run's re-exec restarts
it on the new release.

## Native SSH clients (`localport ssh`)

The CLI reaches a device's SSH server with the system OpenSSH client and a
consumer credential (`localport login` or `localport setup`). Code:
`internal/cli/ssh.go`, `internal/identity/session.go`.

Mint: `POST /v1/sessions` on the control plane the credential came from, no
session, body
`{"device_host","kind","login","client_ssh_pubkey","cert_chain","timestamp","sig"}`:
`kind` `ssh`, `client_ssh_pubkey` the client key in authorized_keys form,
`cert_chain` the credential's certificate PEM, `timestamp` Unix seconds, and
`sig` standard base64 of the credential key's signature over SHA-256 of
`"localport-session-request-v1"`, then `device_host`, `kind`, `login`,
`client_ssh_pubkey`, `cert_chain` and `timestamp` (decimal) each as a 4-byte
big-endian length and its bytes, then `timestamp / 60` as 8 bytes big-endian;
the control plane accepts it within a minute of its clock. The answer is
`{"certificate","url","host_key","device_host"}`: an OpenSSH user certificate
for the client key, valid 5 minutes, whose one principal is the login; the
WebSocket URL on the device's edge; and the device host key
(`ecdsa-sha2-nistp256`). Transport failures, `5xx` and `429` are retried within
the retry budget.

Files, under the state root (the directory holding `identity/`): per
credential, device and login, the client key
`ssh/<team>/<kind>-<identity>/<login>@<device-host>` (ed25519, OpenSSH format,
0600, generated on first use, never sent), its certificate beside it as
`<login>@<device-host>-cert.pub` and the edge URL as
`<login>@<device-host>.url`, so runs for two logins never replace each other's
certificate; and, per credential, `known_hosts` beside them, one line per
device host. A login is refused when the device's login rule refuses it
(`config.ValidLogin`), when it starts with `-` or holds any of ``' ` " ; & < >
| ( ) { } $``, on a Windows client when it holds `\`, `*` or `?`, and elsewhere
when it ends in `\` or holds `\\`. A Windows domain account is named in its UPN
form, `alice@corp.example`; `localport ssh` splits `[login@]<device-host>` at
the last `@`. `ssh-proxy` only reads the client files: without a certificate,
URL or client key it fails with AG101 and names the `ssh-cert` command.
`ssh-cert` mints only when the stored certificate is not for this key and
login, or has under 60 s left. It checks the answer (a user certificate for the
client key and exactly the login, not expired, an `ecdsa-sha2-nistp256` host
key, a `wss` URL) before writing, then replaces the device host's `known_hosts`
line with the answer's host key, writes the URL and the certificate, each
atomically, all under the lock `ssh/.lock`, so concurrent connections mint
once.

Stream: `ssh-proxy` dials the URL, sends the certificate in SSH wire form as
the first binary WebSocket message, runs the first connect's prelude with the
host key `known_hosts` holds at start, then carries the SSH connection in
frames (see [Resumable connections](#resumable-connections)). The end of its
input is a deliberate close. A first stream the edge refuses with `edge_full`,
`no_session_mux`, `wrong_edge` or `edge_shutdown`, before the connection runs,
gets one new certificate (held in memory, never written to the certificate
file) and one more try. A stream lost without the agent's close, with no
close frame or a reason in `sshResumableEnds` (`closed`, `edge_shutdown`,
`edge_lost`, `device_offline`, `agent_closed`, `no_session_mux`, `edge_full`,
`wrong_edge`), is resumed within 5 minutes: a mint with `resume_certificate`
(never written to the certificate file), a new WebSocket with the resume
certificate first, then the resume prelude. Any other close reason, or a final
refusal, is printed as `error: the session ended: <reason> [AG109]`, the
edge's reason unchanged. A resume answered 4 prints the agent's end reason
the same way (without it when the agent sent none a client accepts) and is
not retried.

`localport ssh-config <device-host>...` prints, per device:

    Host <device-host>
      ProxyCommand "localport" ssh-proxy --identity <ref> "%r" "%h"
      IdentityFile <client dir>/%r@<device-host>
      CertificateFile <client dir>/%r@<device-host>-cert.pub
      UserKnownHostsFile <client dir>/known_hosts
      HostKeyAlias <device-host>
      StrictHostKeyChecking yes
      IdentitiesOnly yes
    Match host <device-host> exec "\"localport\" ssh-cert --identity <ref> \"%r\" \"%h\""

ssh runs the `Match exec` while it reads its config, so the certificate is
fresh before ssh loads it and before the proxy starts; a failed mint leaves
`ssh-proxy` with no usable certificate, so ssh stops at the proxy and never
connects to the host name directly. ssh runs both commands through the shell,
so the command, the login and the host are double-quoted, and a localport
path or state root holding a quote, `$`, `` ` ``, a line break or, outside
Windows, `\` is refused. OpenSSH before 9.6 passes a user or host name given on
its command line to these commands unfiltered (CVE-2023-51385); with such a
client on `PATH`, `ssh-config` prints a warning on stderr.
`localport ssh [login@]<device-host>`
runs the same mint and then the system `ssh` with these options; with an
OpenSSH client older than 9.9 it prints a one-line notice that the
connection uses `curve25519-sha256`, not post-quantum key exchange.

## Remote access (`localport access`)

A fleet has no public endpoint. A consumer presents a client certificate; the
fleet's grants decide whether that certificate's identity may reach the device,
and the device decides which of its ports are open.

One connection carries every forward:

```
localport access plc-01-factory.ap.localport.dev -L 5020:502 -L 8080:80

  one TLS connection   SNI = the device host, ALPN h2, client certificate
  one CONNECT stream   per accepted local connection
      CONNECT plc-01-factory.ap.localport.dev:502
      CONNECT plc-01-factory.ap.localport.dev:80
```

The CONNECT authority must be the device the connection was opened to, and its
port must be one the device serves. Refusals come back as status codes:

| Status | Meaning                                                      |
| ------ | ------------------------------------------------------------ |
| `405`  | not a fleet device address                                    |
| `421`  | the authority is not the device this connection was opened to |
| `400`  | the authority carries no usable port                          |
| `403`  | the identity has no access, or the port is not allowed        |
| `502`  | nothing is listening on that port on the device               |
| `503`  | the device is busy                                            |

The connection is closed when the device disconnects, when the certificate
chain expires, when a grant is narrowed, and when the certificate is revoked.
The command re-dials on the next forward, and the new attempt is refused if the
grant no longer covers it. An idle connection is pinged after 30 s and dropped
if the ping goes unanswered for 15 s.

A forward listens on `127.0.0.1` by default, reachable by every local user.
`-L unix:<path>:<device port>` listens on a Unix socket created with mode
`0600`. A stale socket with no listener is replaced. A live socket or any other
file at the path is refused. The parent directory must be writable only by the
owner (for example `/run/user/<uid>`), since whoever can write it can replace
the socket. Not available on Windows.

**The agent follows no HTTP redirect.** A `3xx` from a control-plane call, the
CI token request or the WebSocket upgrade is a terminal error reported with its
status. Following it would send the token or CSR to the `Location` host.

**Every connection to Localport requires TLS 1.3**: both carriers, the consumer
connection and the control-plane calls. TLS 1.3 encrypts the client Certificate
message, which carries the consumer's SPIFFE identity. Under TLS 1.2 it is sent
in the clear. No flag or environment variable lowers the minimum. The RDP
gateway's connection to the device's own RDP target accepts TLS 1.2 or later.

**Server verification uses the system trust store.** The edge presents its
region zone wildcard certificate, publicly trusted and issued by Let's Encrypt,
as its mTLS server identity. It is not signed by the tunnel CA. The CA in a
`--pem` file or `.p12` archive is used for the other direction only, as part of
the chain the consumer presents.

A `--pem` file must still contain at least one CA certificate. That is checked
when the file is loaded, so a file without a chain fails locally with a clear
message instead of as a handshake alert from the edge.

### Human sign-in (`localport login`)

For a person, not a machine. RFC 8628 device authorization needs nothing on this
machine beforehand (no token, no team, no identity) and no browser redirect to
localhost, so it works over SSH into a jump box.

```
localport login
  ├─ P-256 keypair generated locally
  └─ POST /v1/mtls/device/start  { csr_pem, hostname, agent_os }
       ← { device_code, user_code, verification_uri,
           verification_uri_complete, interval, expires_in }

     prints:  Open https://dashboard.localport.io/device?code=HBQX-4T2M
              or go to https://dashboard.localport.io/device and enter  HBQX-4T2M

  POST /v1/mtls/device/token  { device_code, csr_pem }
       ← 428 { "error": "authorization_pending" }   ... keep polling
       ← 200 { state: "verify_root", team_id, identity, signing_root, root_chain }
            nothing claimed; the agent walks root_chain from its pin
  POST /v1/mtls/device/token  { device_code, csr_pem, root_pin }   same key, at once
       ← 200 { cert_pem, ca_chain_pem, identity, team_id, not_after,
               signing_root, root_chain }

  ~/.localport/identity/<team>/user-<username>/{cert-<serial>.pem,key-<serial>.pem,meta.json}
```

The root is verified before the device code is spent. The pin the agent
walks from is `--fingerprint` or `LOCALPORT_TEAM_FINGERPRINT` when set,
otherwise the root stored for `<team>/user/<identity>`, otherwise none (the
first sign-in trusts the answer). A root that does not chain is refused
locally (AG169) with its fingerprint and `localport login --fingerprint
<new>`, so a refused root never uses a slot of the live sign-in cap. Only the
current root's pin claims; a rotation between polls answers `verify_root`
again, and the agent accepts at most 3 in a row.

`hostname` and `agent_os` describe the machine, not the person. The approval
screen shows them beside the requesting address, so somebody signing in from a
laptop and a jump box can tell which one is asking. Both are self-asserted and
optional, like `agent_version` and `agent_os` on Register; no access decision
depends on them.

- **Both URIs are printed, and the prefilled one leads.**
  `verification_uri_complete` (RFC 8628 §3.3.1) carries the code so the common
  path is one click; the bare address and the code are printed beside it for a
  browser on another device. The approval screen shows the requesting IP and
  what the certificate will reach. Nothing auto-submits, and the code stays
  visible so it can be checked against what is on screen.
- **Both URIs must be https on the API's registrable domain** (eTLD+1; an IP
  or single-label API host must match exactly), with no user info, control,
  bidi or zero-width characters. Otherwise login fails before printing
  anything.
- **The CSR goes up at the start**, and the server pins its hash. The human
  approves one key, and only that key can collect.
- **Pending and slow-down continue the poll.** `SE021` is RFC 8628
  `authorization_pending`. `SE022` is `slow_down`, which adds 5 seconds to the
  interval. Every other refusal, whether unknown, denied, already consumed or
  expired, is the same opaque message, so a guessed device code cannot be used
  to map the state of somebody else's sign-in. The agent branches on the code,
  never on message text.
- **A sign-in certificate does not renew.** It lives hours; re-running
  `localport login` is how a fresh one is obtained. The identity is the
  person's immutable username, so removing them from the team ends it. The
  control plane refuses `/v1/mtls/certs/renew` for a sign-in certificate, and
  the agent does not ask: the credential records `source: sso`, and `Renew`
  refuses before building a request. The control plane sends no `renew_after`
  for a sign-in, and the field is omitted from `meta.json`. `localport access`
  prints the expiry and that `localport login` is how it comes back.

### Stored identity (`localport identity`)

`localport setup <TOKEN>` spends a single-use setup token against the control
plane, keeps a private key that never leaves the machine, and stores the result
in the store of the process (directories `0700`, files `0600`):

- unprivileged: `$LOCALPORT_HOME/identity/`, or `~/.localport/identity/` when
  `LOCALPORT_HOME` is unset;
- privileged (root, an elevated Administrator, or `localport run --system`
  or `--service`):
  `identity/` in the machine-wide config directory, `/etc/localport-device`,
  `/Library/Application Support/localport-device` or
  `%ProgramData%\localport-device`.
  `LOCALPORT_HOME` is ignored and the directory is never followed as a
  symlink. A privileged process reads no other directory, so credentials
  under `$HOME/.localport` are not used by it; `sudo localport login` or
  `setup` stores them here.

Each process uses one root, the same one its local config uses. An
unprivileged process with neither `LOCALPORT_HOME` nor a home directory has no
root and refuses to start.

On Windows the machine-wide credentials are shared by the elevated
Administrator that runs `up` and the device service, which runs as the
virtual account `NT SERVICE\localport-device`: files under its `identity\`
directory grant SYSTEM, Administrators and that account, and only a
privileged process, and only for paths under `identity\` and `state\` (see
[Agent state](#agent-state)), accepts that account as an owner or writer. The rest of the directory belongs to
Administrators: the service may read the directory and `agent.yaml`, read and
write `run.lock` (to lock it and record its PID; on Linux and macOS the lock
is held on the directory), and cannot open the config lock
(`agent.yaml.lock.d` on Linux and macOS, `agent.yaml.lock` on Windows). The
machine-wide directory holds the devices' private keys; keep it out
of backups and configuration management.

```
<team>/<kind>-<identity>/
  cert-<serial>.pem   leaf first, then the issuing chain, which is what the agent presents
  key-<serial>.pem    P-256 private key, generated locally, never transmitted
  meta.json           identity, team, team_name, kind, spiffe_id, source, api_url,
                      serial, not_after, the cert and key file names, and
                      renew_after only when the credential renews; a
                      consumer credential adds signing_root, its pinned team
                      signing root (see "Team signing root"); a device
                      credential adds device and enrolment
  ticket_keys.json    device only: { version, signing_root, keys: [{ kid,
                      public_key }], revoked_kids, recording_key,
                      receipt_keys: [{ kid, public_key }] }, the verified team
                      key set and pinned team signing root;
                      the session CA keys (SSH user certificate signers) the
                      device pins
.store.lock           held shared by every holder of a lock below, exclusively
                      by `service uninstall --purge`
.generation           a 16-byte random store epoch, then one byte appended
                      after every write (save, renewal, promotion, key set,
                      remove, purge) under that write's lock; the first
                      write creates the file with a new epoch and its byte
                      in one step (written to a temporary file in .locks,
                      then hard-linked into place). Epoch and count (size
                      minus 16), read on one descriptor, tell a reader
                      whether anything changed since it last read the store;
                      a file recreated after a purge has another epoch
.locks/<sha256 hex of "<team>/<kind>-<identity>">/
  .renew.lock         serializes the credential's writers (save, renewal,
                      promotion, remove)
  .keys.lock          serializes ticket_keys.json writers; taken after
                      .renew.lock, never before it
```

The lock files live outside the credential directory, so a credential is
deleted whole while its writers' lock is held. Only `service uninstall --purge`
deletes lock files: it holds `.store.lock` exclusively, so no lock below it is
held or awaited, deletes `.locks`, deletes `.generation` when nothing but it and
`.store.lock` remains, and on Linux and macOS then deletes `.store.lock`. On Windows `.store.lock` stays: a deleted file there
is delete pending while a handle is open, and opening it meanwhile fails
instead of waiting. A process that takes a lock checks afterwards that the path
still names the file it locked, and opens it again when a purge deleted it in
between. A lock wanted while a purge runs is refused with `AG149`. The hashed
directory name carries no team or device identifier.

Before every read and write, each directory from the base (`LOCALPORT_HOME`,
`~/.localport` or the machine-wide config directory) down to the credential is
opened without following links and must be a directory owned by the agent's
user. The base may be a symlink only when it comes from `LOCALPORT_HOME` or
`$HOME`, and its target must have the same owner. The machine-wide config
directory is never followed. A failing path is refused, never repaired.
`meta.json`, `pending.json`, the certificate, the key and `ticket_keys.json`
are opened with `O_NOFOLLOW` (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows) and
must be owner-only.

A save writes the certificate and key under new serial-named files, then
`meta.json`, which names them. Writing `meta.json` is the commit point, so a
save interrupted before it leaves the previous credential loadable. Files from
earlier saves are removed afterwards.

`team_name` is the team's display name. `localport identity list` prints it so a
person holding credentials in two teams can tell them apart, and nothing else
reads it. It is omitted when the control plane could not resolve it, and a
record without it still loads. A renewal refreshes it but never blanks it.

`source` is `token`, `oidc` or `sso`. Only `token` is a renewing source, and
any other value is treated as non-renewing. A workload (`oidc`) certificate is
held in memory for one run and never renewed: the control plane refuses its
renewal, and the job requests a new certificate with a new workload token. A
renewal carries the source forward unchanged.

`meta.json` is validated on read and on write. A record naming an unknown kind
or source, missing an expiry, or pairing a non-renewing source with a renewal
deadline is refused at the store, as is a device record without a valid
`enrolment` (16 bytes, unpadded base64url) or another kind's record carrying
one.

**The path and every identity field are read from the certificate, never from
the response body.** One machine may hold credentials for several teams, and
`user` and `client` are separate SPIFFE namespaces that may hold the same name,
so the path carries both.

The path carries no control-plane component. `--api` exists for development, and
a developer running two side by side sets `LOCALPORT_HOME` to isolate the whole
store of an unprivileged process. Which plane issued a credential is recorded as
`api_url`, which is where renewal reads it.

Components are used verbatim, with nothing escaped, sanitized or folded. Each is
checked against the control plane's identity grammar of lowercase alphanumerics
and internal dashes, no leading or trailing dash. Anything else is refused, not
repaired, since a repaired component names a different credential than the
certificate does.

`localport access` with no `--pem` and no `--p12` presents this credential.
When a machine holds several, a selector picks one:

```
gw-01                     a bare identity
<team>/gw-01              narrowed to one team
<team>/client/gw-01       fully qualified
```

Two segments are team/identity, never kind/identity. The three-segment form
exists because a team may hold a `client` and a `user` credential under the same
name.

Precedence is `--identity` > `LOCALPORT_IDENTITY` > an interactive choice. A
selector that was supplied and matches zero or several credentials is an error,
never a prompt, so a typo cannot select a different principal. The prompt
appears only when no selector was given, only on a terminal, and never under
`--config`; everywhere else an ambiguous match is refused with the full form of
each candidate.

The certificate reaches TLS through a callback rather than being copied
into the config, so a renewal is picked up on the next handshake without
restarting. A reload that finds a different SPIFFE identity in the file is
refused, and the process keeps presenting what it opened with.

**Renewal carries no bearer secret.** The agent proves it still holds the
current certificate's private key:

```
POST /v1/mtls/certs/renew
{ cert_pem, csr_pem, signature }

signature = base64( ECDSA-P256( oldKey, SHA256( csrDER
                                              || uint64be(unixSeconds / 60)
                                              || hex(oldCertSerial) ) ) )
```

The minute bucket bounds replay without a nonce store (the server accepts the
minute either side of its own). The serial binds the signature to the one
certificate it was made for, so an intercepted renewal cannot be replayed
against another certificate of the same identity.

Only an unexpired certificate issued to this agent renews. A certificate
downloaded from the dashboard or already expired is refused, and
`localport setup <TOKEN>` issues a new one.

This digest is a wire format shared with the control plane. Both sides pin it
with the same test vector; do not change one without the other.

The signature is recomputed on every attempt, because a retry that crosses a
minute boundary would otherwise send a signature the server no longer accepts.

Renewal is due at `renew_after`, which the server sets about two thirds through
the lifetime. For a setup-token
certificate it is at least an hour before expiry. For a device certificate it
is capped at expiry and can equal it, for example under a team CA that expires
soon; an expired device certificate still renews at the device route. The
server's value is authoritative: only setup-token and device certificates
renew, and a sign-in, dashboard or workload certificate carries no
`renew_after` on the wire. A setup-token certificate whose renewal would fall
past its token's expiry or renewal stop, or within an hour of its own expiry,
carries none either and is not renewed: the agent stores no deadline and never
sends a renewal for it. The loop logs once that it does not renew and when it
expires, and `localport identity renew` refuses it with `AG007`. A device
certificate always carries one; an enrolment or device renewal answer without a
parseable `renew_after` is refused. The loop runs inside `localport access`; a
machine that is not permanently connected should run `localport identity renew`
from a daily timer instead. The previous certificate stays valid until its own
expiry, so rollover overlaps.

### Agent state

Every file the device service writes outside the store lives in the agent
state directory:

- systemd and OpenRC: `/var/lib/localport` (the systemd unit declares
  `StateDirectory=localport` with mode 0700);
- OpenWrt (procd), whose `/var` is not persistent: `/etc/localport-device/state`;
- macOS: `/Library/Application Support/localport-device/state`;
- Windows: `%ProgramData%\localport-device\state`, whose DACL grants the device
  service's virtual account, SYSTEM and Administrators;
- unprivileged: `$LOCALPORT_HOME/state`, or `~/.localport/state`.

On Linux and macOS the system directory belongs to the agent account with mode
0700. `localport up` and `service install` create it and refuse one owned by
another account, open to group or others, or a link; it is never narrowed.

```
recordings/                      the recording spool (see "Delivery and spool")
<sha256 hex of "<team>/<kind>-<identity>">/
  desktop_pins.json              device only: { <kind>: { target, key_sha256 } },
                                 the desktop target server key a person trusted on
                                 the first browser connection, per desktop kind
  .pins.lock                     serializes desktop_pins.json writers (the agent
                                 and `set --rdp-reset-pin`, `--vnc-reset-pin`)
  .sessions.lock                 held by the one process that serves the device's
                                 sessions
  enrolment                      device only: the credential's `enrolment` the
                                 directory's contents belong to, written last
```

Each directory is walked from the state directory without following links and
must be owned by the agent's user; `desktop_pins.json` is opened with
`O_NOFOLLOW` (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows) and must be
owner-only. The agent takes no lock in the store to serve a device.
`localport identity remove` of a device first marks its entry in the
invoker's local config `removing: true` and, as root, has the process serving
the devices reload. A run serves no marked entry, the session helper refuses
its sessions as an unknown device, and `up <device>`, `down` and `set`
refuse it with `AG196`. An `up <join-token>` that enrols the same device
again replaces the marked entry with a fresh, unmarked one and wins: the
removal stops with `AG197` and deletes nothing more. The run that serves the config (it holds `run.lock`) owns the device's
state directory and removes the device in two phases: its status row reads
`removing` while the device's sessions end with `config_changed` and new
sessions to it are refused, the connections left after that wait are
closed, and once every session ended the run deletes the state directory
and then the row. Sessions that outlast the close leave both until the run
exits; a run's start deletes the state directory of every device it does
not serve. The root command waits for the row to go; a row still listed at
the wait's end refuses `AG196` with the state and credential kept (or
`AG197` when the device was enrolled again). With no run serving the
config, the command takes `run.lock` itself and deletes the state
directory; an unprivileged command always does, as it refuses while a run
holds the lock. Last, under the config lock, the command deletes the
credential and drops the entry in one step, only while the entry still
carries the mark; an enrolment that cleared it keeps its credential
(`AG197`). A command that stops before then leaves the mark, and running
`identity remove` again resumes from it. The removal
of an unrecorded enrolment deletes the state directory before the
credential too, so a refusal leaves both for a retry. A repeat enrolment of the same device deletes nothing: the new
credential carries a new `enrolment`, and the process that serves the device,
holding its sessions lock, resets a directory whose `enrolment` file names
another enrolment, or none, before it serves sessions (every entry but the two
lock files; the `enrolment` file is written last). A running process that
sees the new enrolment ends the device's sessions (`config_changed`) and
starts it again; pins of the previous enrolment are never read or written
after the reset. `service uninstall
--purge` empties the state
directory and, on Linux and macOS with the identity directory removed, removes
it.

### Team signing root

Every key set, rotation and session certificate answer verifies to the team's
Ed25519 signing root (`internal/identity/signed.go`). A signed document is
`field(kind) field(team_id) field(subject) i64(issued_unix) i64(expires_unix)
field(payload)`, where `field` is a 4-byte big-endian length and the bytes and
integers are big-endian; the wire form is `{ "document", "signature" }`
(unpadded base64url; a recording answer adds `kid`) and the signature is
Ed25519 over the document bytes. Verification refuses a bad signature,
trailing bytes at any level, another kind, team or subject, `issued` more than
60 s ahead of the local clock and `expires` more than 60 s behind it (AG168).
Kinds: `localport key-set v1` (subject the device ref
`<team>/device/<identity>`, payload `field(nonce) u64(version)
field(recording_key)`, then lists of ticket keys `field(kid) field(pub)`,
revoked kids `field(kid)` and receipt keys `field(kid) field(pub)`, each a
4-byte count first; a ticket kid matches `^[a-z0-9-]{1,32}$` and a receipt
kid is the receipt key's id, a canonical lowercase UUID), `localport device-cert v1`
(subject the device ref, payload `field(certificate)`, the issued leaf's DER),
`localport mint v1` (subject the consumer certificate
serial in lowercase hex, payload `field(certificate) field(url)
field(host_key) field(device_host)`), `localport root-rotation v1` (empty
subject, signed by the old root, payload `field(old_pub) field(new_pub)`).
The recording kinds `localport recording-request v1`, `localport
recording-receipt v1` and `localport recording-refusal v1` are in "Session
recording", request signatures and signed answers.

The pin or fingerprint of a root is lowercase hex SHA-256 of its 32 key
bytes. Answers carry `signing_root` (unpadded base64url) and `root_chain`,
rotation documents oldest first, at most 64 (a longer chain is refused
AG193 before any document is read; the control plane caps the rotations in its
90-day window at 16 routine and 48 marked as exposed). The walk starts at the pinned root: a
document whose old key has the current pin is verified with that key and moves
the pin to its new key; the walk must end at `signing_root`, else AG169. Pins
come from the join token (devices, stored in `ticket_keys.json`), the setup
token `lps_<32 base62>_<pin>` (sent as `pin` with the redemption), or, for
`localport login` and the CI workload identity, a configured fingerprint
(`--fingerprint`, `LOCALPORT_TEAM_FINGERPRINT`) or else first use. A sign-in
for a credential already stored needs its pinned root or a chain from it.
Consumer credentials store the root in `meta.json` `signing_root`; a
consumer renewal keeps it, or moves it along a chain the answer carries.
`localport login` prints the fingerprint.

`POST /v1/sessions` answers add `signed` (a `localport mint v1` document),
`signing_root` and `root_chain` beside the plain fields. The CLI verifies the
answer from the credential's pinned root before it writes known_hosts or the
certificate, and uses the document's values.

### Device enrolment and rollover

`localport up <join-token>` checks or creates the store directory, then
spends a single-use join token `lpj_<52 lowercase base32>_<pin>` at
`POST /v1/devices/enrol { join_token, csr_pem }` and stores a `device`
credential. The pin travels inside the token, whose stored hash binds it. A token outside that grammar is refused before any request. A device identity is `<tunnelIdentifier>.<prefix>`; each half
follows the component grammar above, and the credential lives in
`<team>/device-<tunnelIdentifier>.<prefix>/`. Its `meta.json` adds `device`:
the device host and its region, and `enrolment`: 16 random bytes, unpadded
base64url, drawn when the enrolment is saved and kept by every renewal. The enrolment and renewal answers carry
`key_set` (a signed `localport key-set v1` document), `signing_root` and
`root_chain` (see "Team signing root"). At enrolment the root must be the
token's pin or chain from it, else the credential is refused (AG169) and
nothing is stored; a renewal's set verifies from the root stored in
`ticket_keys.json`. A verified set replaces the stored one; a kid absent from
it or listed in `revoked_kids` is refused. `revoked_kids` lists the kids
revoked in the last 24 hours (the control plane drops older ones, which are
absent from `ticket_keys` too). A set with more than 64
`ticket_keys`, 64 `receipt_keys` or 1024 `revoked_kids` is refused when
received and when read back from `ticket_keys.json`. A lower `version` than the stored
one is refused (AG170) and an equal one writes nothing. A stored set stays in
use after its document's expiry. The set is written after the credential is
stored; a failure to write or verify a renewal's set is reported and never
fails or undoes the credential write. An enrolment answer without `key_set`
is refused (AG003), since the pinned root is stored with it. A token whose pin
names neither the team's current root nor a root rotated away within 90 days
is refused `409` `SE042` before it is spent; a new join command carries the
current pin. Setup tokens (`lps_<secret>_<pin>`) are refused the same way.

A device also fetches the set on its own at
`POST /v1/devices/keys { cert_pem, nonce, signature }`: `cert_pem` is its
current certificate, `nonce` is 32 fresh random bytes (unpadded base64url) per
attempt, and `signature` is standard base64 of its key's signature over
SHA-256(`"localport-device-keys-v1"` || the nonce's length as 4 bytes
big-endian || the nonce || the certificate serial in lowercase hex). The
response is `{ key_set, signing_root, root_chain }`; the signed set must
repeat the attempt's nonce (a replayed answer fails with AG168) and verify from
the stored root, and it replaces the set the same way. A response without
`key_set` is refused (AG003); an empty ticket key list is a valid set. An
unreadable `ticket_keys.json` holds no usable pin, so no fetch is sent. The refresher
(`internal/identity/keyrefresher.go`) fetches once at start when the stored set
is empty, then every 6 hours with ±10 % jitter, on demand, and after a
revocation hint, at most once per 5 minutes, with concurrent requests sharing
one fetch. Each fetch signs with the credential current at that moment.
Transport failures, `5xx` and `429` are retried for up to a minute within the
fetch; a fetch that still fails keeps the stored set and is retried after 1
minute, doubling to 30 minutes, each wait with ±20 % jitter, until one
succeeds. A renewal does not trigger a fetch.
The device's settings go to the local config (`agent.yaml`), which `localport
run` reads. Every directory on the walk to the store or the local config must
also be writable by its owner only; a group- or other-writable one is refused.

A device certificate renews at `POST /v1/devices/renew`, with the request and
proof of `/v1/mtls/certs/renew`. An expired device certificate still renews
there, so it is due at once. The answer, a replay included, adds `signed`, a
`localport device-cert v1` document over the issued certificate, beside
`key_set`, `signing_root` and `root_chain`. The device service relays the
answer to the session launcher, which stores the certificate only when that
document verifies from the device's pinned root and signs exactly the leaf
`cert_pem` issues; the team CA is no anchor, since a CA rotation issues from
an unrelated CA. A refused answer (AG168) stores nothing, and a device whose
`ticket_keys.json` cannot be read, so has no pinned root, does not renew. A
`429` is retried after the longer of the
backoff and its `Retry-After` (at most one hour), with jitter, so devices
behind one address do not return in step.

Once the device's signature verifies, `/v1/devices/keys` and
`/v1/devices/renew` answer three refusals that name the device's state, each
`403`: `SE040` an admin disconnected the device (retryable once an admin
reconnects it), `SE041` its certificate was revoked because the device was
removed or enrolled again, and `SE018` its fleet was deleted (both final). Any
other refusal keeps its route's code.

The control plane issues the renewed certificate as **pending** and keeps the
current one live until the device registers with the pending one. The store
holds both:

```
meta.json      current credential
pending.json   renewed credential, with renewed_from = the serial it renews;
               ignored unless renewed_from is the current serial
```

#### Device registration

The control and mux connections present the device certificate as the TLS
client certificate, on raw TLS and in the outer TLS handshake of the WebSocket
carrier. A TLS-intercepting proxy strips it, so a device cannot register
through one. A mux connection reuses the dialer, and so the certificate, of
the registration it binds to. A process-wide TLS session cache serves only
connections without a client certificate; each device certificate has its own,
because the edge restores a resumed session's client certificate from the
handshake that created it.

Rollover:

- Every registration presents the pending certificate when one exists, so an
  agent restarted after the control plane promoted it registers with it.
- A session ends to re-register when the store holds a pending certificate
  whose serial differs from the one the session registered with, as soon as
  no connection is open, checked every minute, and regardless of open
  connections once the current certificate is within 24 hours of expiry. The
  connections still open then are closed.
- The new certificate starts with an empty session cache, so the handshake
  sends it rather than resuming a session bound to the old one.
- The pending certificate becomes current, and the old key is deleted, only
  after a `RegisterAck` on it. A promotion blocked by a renewal in flight is
  retried.
- Once the pending certificate has been presented, the old one is never
  presented again: the control plane may already have promoted the pending one
  and superseded it. A retryable refusal retries with the pending certificate.
  `SE031` on it renews again from the pending key and retries; a definitive
  renewal refusal stops the device. `SE006` (expired) is retried while the
  renewal loop renews the certificate, and stops the device while the loop
  reports a definitive renewal refusal (a `4xx` other than `429` and the
  in-flight `409` `SE037`); a renewal that lands clears it.
- A store read error is retried and never deletes a credential.

`localport access` never offers or selects a device credential, and `setup`
and `login` refuse one. `up`, `setup` and `login` check the store
directory before they spend their one-time secret.

A second `up` for an enrolled device checks its flags before the spend without
the stored entry, since the identity is unknown until enrolment; a flag that
needs the stored entry (`--logins` alone, `--enable desktop` relying on a
stored target) is refused with the remedy: re-enrol without it, then `localport
set`. Before the spend it takes the local config lock and holds it through
enrolment; it then re-reads the config and merges the flags onto the stored
entry as `set` does: each flag given overrides, the rest keep their stored
values. A new identity appends an entry. It prints the settings in force, and a
re-enrolment that changes nothing does not rewrite the config. When the flags
conflict with the stored entry, the stored entry stays in force with the new
credential and `up` exits non-zero naming the conflict and `localport set`. A
stored files root that no longer exists is reported as such, with the stored
entry in force; any other failure to write the config prints the spent-token
remedy. A device entry enabling `terminal` or `files` needs at least one login,
and one enabling neither has none. `localport run` logs and skips a device
whose credential is missing or unreadable and runs the others. In a terminal it
refuses to start when the config lists no device or none can start, and returns
when the last one ends; the device service (`run --service`) instead keeps
running with no connection until a reload or a stop. `localport down` sets
`paused: true` on an entry, which the service then runs no tunnel for, until
`localport up` clears it. A save or local config write that fails after a join
token, setup token or sign-in was spent names the remedy: a new token or
sign-in, then the command again.

### When the control plane cannot be reached

A credential call that fails because nothing answered is retried; one that fails
because it was refused is not.

| condition | behavior |
|---|---|
| transport failure (dial, DNS, TLS, timeout, reset, EOF) | retry |
| failure reading the response body, after any status (reset, HTTP/2 stream reset or GOAWAY, truncated body) | retry |
| `5xx` | retry |
| `429` | retry, honoring `Retry-After` |
| `409` with code `SE037` (a request under the same idempotency key is still running) | retry |
| any other `4xx` | terminal, immediately |

Waits carry full jitter, so many agents recovering from one outage do not retry
in lockstep. Backoff runs 2s to 30s inside a budget of 60s by default.
`localport setup --wait <duration>` extends the budget for a box that boots
before its network is ready, and `--wait 0` makes exactly one attempt for CI.
`--wait` applies only to retryable conditions; a bad token fails at once.

The sign-in poll keeps going through transport failures until its `expires_in`
deadline. If it expires after a run of transport failures, the error reports
the control plane as unreachable.

#### Idempotency keys

Every control-plane `POST` that creates state or spends a secret carries an
`Idempotency-Key` header (draft-ietf-httpapi-idempotency-key-header): a
Structured Field String holding 128 random bits as base32 text, for example
`Idempotency-Key: "QJ7Z2XKCN4M6RT3VWYAB5DEFGH"`. The requests are
`/v1/devices/enrol`, `/v1/mtls/certs` (setup or workload token),
`/v1/mtls/certs/renew` and `/v1/devices/renew`, `/v1/mtls/device/start`,
`/v1/mtls/device/token` and `/v1/sessions`. `/v1/devices/keys` is a read and
carries none.

- One key belongs to one logical request. Each retry in the table above resends
  the same key, since those are the outcomes the agent cannot know or the
  control plane did not record. After any other answer the next request gets a
  new key.
- The sign-in poll takes a new key after each `authorization_pending` (`SE021`)
  or `slow_down` (`SE022`) answer, and repeats a poll whose outcome was lost
  under its key, so a lost answer to the poll that consumed the device code
  returns the same certificate.
- Across attempts of one key the operation fields are byte-identical. The proof
  of possession (the signature over a timestamp or minute bucket) is signed
  again per attempt, since a
  retry can cross the control plane's one-minute window.
- The control plane answers a key whose request is still running with `409`
  `SE037` (retried), a key reused with a different request with `422` `SE038`,
  and a missing key with `400` `SE039`. Both are final and shown with the
  server's code.
- A response the control plane answers from its record of the key, a stored
  certificate or a stored refusal, carries `Idempotent-Replayed: true`. A body
  refused before its credential is checked (`400`) is not recorded, so the key
  then serves a corrected body; a refusal after the credential is accepted is
  recorded, and a corrected request takes a new key.

### A refused certificate is reported

Under TLS 1.3 the client sends its certificate after the server's Finished, so a
server that refuses it cannot say so during the handshake: `tls.Dial` returns a
healthy connection and the rejection arrives on the first read as
`remote error: tls: bad certificate`. `localport access` therefore reports the
error from the remote side of the copy and stays quiet about the local side,
where a client tool closing its own connection is ordinary.

The message names what the holder can check: that the identity has been granted
access to the device, and that the certificate is still valid and unrevoked. The
agent is not told why the edge refused, and does not guess.

### CI workload identity (`localport access --audience`)

A pipeline authenticates with a token its own platform minted. No secret is
stored in the repository, in the CI secret store, or on disk.

```
1  operator creates a setup token with source=oidc; the dashboard returns an
   AUDIENCE (lpa_...) generated by the control plane
2  the job declares `permissions: { id-token: write }`
3  the agent asks the runner for a token stamped with that audience
4  POST /v1/mtls/certs with `X-Workload-Token: <jwt>` and a CSR
5  the certificate is held in memory for the life of the process
```

Detection order:

| Source | When |
|---|---|
| `LOCALPORT_OIDC_TOKEN` | checked first; covers GitLab `id_tokens:`, Buildkite, a projected Kubernetes service-account token |
| GitHub Actions | `ACTIONS_ID_TOKEN_REQUEST_URL` + `ACTIONS_ID_TOKEN_REQUEST_TOKEN` present |

The audience must be supplied (`--audience` or `LOCALPORT_OIDC_AUDIENCE`). The
platform stamps it into the token, so the agent needs it before asking for one.
It is not a secret.

Nothing is written to disk and there is no renewal loop. The certificate lives
as long as the job.
