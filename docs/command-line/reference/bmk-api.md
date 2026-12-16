# bmk-api

`bmk-api` serves the kit's operations to software on the same machine: JSON-RPC 2.0 over HTTP, on a
loopback address or a Unix socket, with a cookie file as Bitcoin Core does. Its methods and their
parameters are in [the local API](../../API.md); the machine-readable description is
[schema/bmk-api-1.json](../../../schema/bmk-api-1.json).
Below is its usage, as written at the head of its source.

## `bmk-api`

```text
  bmk-api --listen 127.0.0.1:PORT --cookie-file PATH [--log PATH] [--policy PATH]
  bmk-api --socket PATH --cookie-file PATH [--log PATH] [--policy PATH]        (Unix)

JSON-RPC 2.0 over HTTP/1.1 POST to `/`, one request per connection, with HTTP basic
authentication by the cookie, as Bitcoin Core's RPC: at start the server writes
`__cookie__:<64 hex>` (32 random bytes) into the cookie file, readable by its owner only, and a
client sends it as `Authorization: Basic base64(__cookie__:<hex>)` (the scheme in any case). On a
system without `/dev/urandom` the cookie file must exist and is read instead. The cookie file is
left when the server is stopped: it opens nothing once the server is gone, and the next start
writes a new one (Bitcoin Core removes its own at the end; that needs a signal handler, which
this program, written without `unsafe` code and with no such dependency, does not have). Only a
loopback address is accepted for `--listen` (port 0 picks a free one); the address bound is
printed as `listening on <address>` on the standard output. A Unix socket is its owner's alone
from the moment its path exists. Each connection is read in a thread of its own (at most 32 at
once, each given 60 seconds in all to send its whole request, however slowly it sends it), so a
connection that sends nothing holds no other; the calls themselves are answered one at a time.
The cookie is checked from the headers, before the body is read, and compared in time that does
not depend on where it differs; a request that gives `Content-Length`, `Authorization`, `Host` or
`Origin` twice, or a length that is not digits, is refused (400). A notification (a request
without `id`) is called and answered `204 No Content`. `bmk-api -h` prints the options.

Read-only unless `--log` is given: the server then appends the custodian's events to that
audit log, and only to it; a call whose events cannot be appended returns nothing (error
-32005), as `bmk` writes nothing then, and `psbt` and `finalize` are held to a policy, as `bmk
psbt --log` needs `--policy` (refused -32002 without one). With `--policy`, every call is held to
that policy, and a call that gives another one is refused (-32002). It connects nowhere and runs
no program. Methods and parameters: `schema/bmk-api-1.json`. Exit codes: 2 usage (a policy file
refused among them), 3 the cookie could not be made, 5 the address or the socket could not be
bound, or the log cannot be read.
```

Start it on a free port of this machine, then call it with the cookie:

```
bmk-api --listen 127.0.0.1:8339 --cookie-file ~/.bmk/api.cookie
curl -s --user "$(cat ~/.bmk/api.cookie)" -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":0,"method":"getinfo","params":{}}' http://127.0.0.1:8339/
```

With `--log`, the server appends the custodian's events to that audit log, and a call whose events
cannot be appended returns nothing (error -32005). The window of [Custodian mode](../../guide/custodian-mode.md)
makes the same calls in its own process.
