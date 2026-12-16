# Request plans and evidence

The agent writes a plan from the routes list, their parameters and what earlier cases answered, not from the handlers. The plan is data; it cannot contain commands, launch hooks or external URLs. The one exception is the `target` of a [remote run](remote.md), which must equal the origin given to `--remote`. Keep it in a private temporary directory outside the target repo. Use synthetic IDs and expected values.

```json
{
  "target": "http://127.0.0.1:48173",
  "cases": [
    {"id": "anonymous-health", "path": "/health", "expect_status": [200]},
    {
      "id": "peer-identity",
      "path": "/api/me",
      "headers_env": {"Authorization": "DAST_PEER_AUTH"},
      "expect_status": [200],
      "expect_json": {"id": "synthetic-peer"}
    },
    {
      "id": "peer-cannot-read-owner-document",
      "path": "/api/documents/synthetic-owner-document",
      "headers_env": {"Authorization": "DAST_PEER_AUTH"},
      "requires": ["peer-identity"],
      "expect_status": [403, 404]
    }
  ]
}
```

Use the app's actual routes and policy. Add an owner identity and allowed-read control, and verify the fixture exists; otherwise a missing object can make an authorization test pass for the wrong reason. Each access case can depend on both the owner's successful read and the peer's identity check. For tests with a 200 response, assert concrete synthetic fields with `expect_json`.

Only `target`, `cases`, `headers` and, on a loopback run, `witnesses` are accepted at the top level. The plan's `headers` are written like a case's and go under every case sent to the target; a case's own header of the same name wins. Use them for what the app wants of every caller: some apps refuse a client whose `User-Agent` is not a browser's, and `peek.py` on the first refused case says so. Cases require unique lowercase `id`, origin-relative ASCII `path`, and a nonempty array of expected status codes. Optional fields:

- `headers_env`: header names mapped to `DAST_` environment variable names. Supply complete header values via the process environment without printing them. Values must belong to disposable test accounts. Missing/invalid values reject the whole plan before the first request, and the error names the case and the variable. Transport headers cannot be overridden.
- `headers`: 1 to 10 header names mapped to a short printable text that is not a credential: `{"Origin": "https://other.example", "Accept": "text/html"}`. A `{name}` anywhere in the text is filled from a `take`, which is how a CSRF token from the sign-in answer goes back as `{"X-CSRF-Token": "{csrf}"}`, and how a cookie that was taken is sent again as `{"Cookie": "sid={sid}"}`. On a case with a `session`, a `Cookie` here is sent after the session's own cookies, which is how a planted device cookie travels with a victim's session. A name stands once in a case, in `headers` or in `headers_env`. On a loopback target `Host` may be set here, to ask what the app builds from it (a reset link); the connection still goes to 127.0.0.1. In remote mode it may not.
- `expect_json`: a nonempty object of fields the answer must hold. A nested object is compared field by field, so `{"data": {"admin": false}}` passes when the answer's `data` has other fields as well; every other value, a list included, must be equal with the same type. A value that is `{name}` and nothing else is a taken value, with its type: `{"version": "{v}"}` says the version is still the one read earlier. An answer sent as `text/event-stream` (MCP's streamable HTTP) is read as the data of its last event that has any. Returned values are never projected.
- `{run}`: not a field but a name every case may use, in its `path`, in a `headers` text, in an uploaded file's name and anywhere inside a body or check text (`"username": "dast-peer-{run}"`, `expect_text: ["dast-doc-{run}"]`). The runner replaces it with six characters that are new in every run and stand in the report as `run_tag`. Use it in every name a plan creates, so that a second run or a reproduction never meets what the first one left.
- `requires`: IDs of preceding cases that must pass without a coverage gap. Failed identity checks therefore prevent dependent access tests from running.
- `after`: IDs of preceding cases that must have run, whatever their result; the case is `not-run` with the gap `prerequisite-not-run` only when one of them did not run. Use it for a case that judges or follows an earlier case expected to fail: the owner's re-read after a peer's write, the cases that show what a session-fixation or reset flaw lets an attacker do. `--only` brings these cases along.
- `expect_text` and `forbid_text`: 1 to 20 short strings that the response body must contain, or must not contain. Use synthetic canaries (a fixture's title, another user's document ID): `forbid_text` is how a list or search case proves that the peer does not see the owner's rows. A text that is `{name}` and nothing else is a taken value, so `forbid_text: ["{old}"]` says that the answer no longer shows it. The report gives the boolean result and, when it is false, the places in the list of the texts that failed (`text (2)`), never the texts. A `forbid_text` passes as well when the app reformats the text (a search that wraps hits in `<mark>`), so give each forbidden canary an allowed control that expects it on the same route.
- `expect_canary` and `forbid_canary`: 1 to 20 SHA-256 digests (64 lowercase hex) of canary markers. The runner cuts the body into runs of letters, digits, `_` and `-` of 8 characters or more, hashes each, and checks that every expected digest is among them (`canary`), or that no forbidden one is (`canary_absent`). Prefer a marker the app's own seed data already holds; otherwise seed one in the disposable copy, such as `dast-` and 24 random hex digits. The plan holds only the digest: `printf %s MARK-acme-doc-a1 | shasum -a 256`. A marker must stand in the body with no letter, digit, `_` or `-` beside it.
- `policy`: the cell of the access policy that the case tests; see [Access policy cases](#access-policy-cases).
- `expect_headers` and `forbid_headers`: 1 to 10 response header names, each mapped to a short text. `expect_headers` passes when the header is present and its value contains the text; `forbid_headers` passes when no such header contains it. An empty text means the header itself: present, or absent. Names and texts compare without regard to case. A text that is `{name}` and nothing else is a taken value: a sign-in that must give a new session cookie expects `{"Set-Cookie": "sid="}` and forbids `{"Set-Cookie": "{before}"}`, where `before` was taken from the cookie the browser held before signing in. Use them for what an answer must announce (`{"WWW-Authenticate": "resource_metadata"}` on a 401) or must not serve (`{"Access-Control-Allow-Origin": "*"}`). Only the boolean result is projected.
- `session`: a lowercase label. The cookies a response sets are kept in memory under that label and sent with every later case that names it, whatever their `Path` and `Secure` say, so a `Secure` cookie works on `http://127.0.0.1`. A cookie the server clears is dropped. A login case and the cases of that identity share one label. An `Mcp-Session-Id` header in a response is kept and sent on the same way. Cookie values and session IDs reach only the private HAR.
- `session_token`: on a case with a `session`, the field names that lead to a token in the JSON answer, such as `["data", "auth_token"]`. The token is kept in memory under the session's label and sent as `Authorization: Bearer <token>` with every later case of that session; a case's own `Authorization` from `headers_env` wins. The case fails its `token` check when the answer holds no token there, or one that could not stand in a header. The token reaches only the private HAR.

- `denied_to`: on a `GET`, or on a `POST` that only reads (a method of an RPC-style API, a search, a query), 1 to 4 other identities that must not get what this case gets: `anonymous`, or the `session` of a preceding case. After the case passes, the runner sends the same request (path, `headers` and, on a `POST`, the `json` or `form` body) once as each of them, as a case named `<id>-as-<identity>` that requires this one. That case passes when its status is one of `denied_status` (`[401, 403, 404]` when left out) and the answer holds none of this case's `expect_text` and `expect_canary`. For a list or a search, where another user rightly gets a 200 with rows of their own, write `"denied_status": [200]` and let the canary judge. The replays are written into the plan the run keeps, so `--only <id>-as-<identity>` reproduces one. Do not put it on a write: the other identity's write needs a value of its own and the owner's re-read, and a write that is replayed and accepted has changed the object for every case after it.
- `timeout`: seconds this one request may take, 1 to 30; 5 when left out. For an answer that waits on a model, an import or an outbound call. The run's time grows by what the case asks for beyond 5.
- `same_as`: the ID of one preceding case. The case passes its `same` check when its answer has the same status and the same body, byte for byte, as that case's answer. Use it for two answers that must not differ: a failed sign-in for an account that exists and for one that does not. An answer that carries a timestamp, a request ID or a form token never compares equal: use `like` for it.
- `like`: the ID of one preceding case. The case passes its `like` check when its answer has the same status and the same words as that case's answer once what differs between any two answers of one page is set aside: scripts, attribute values (form tokens), long tokens, numbers, and the values each of the two requests sent. When they differ, the row's `differs` names up to six plain words that one has and the other has not (`["failed", "Failed"]`). Use it for a page with a form token: a failed sign-in for an account that exists and for one that does not, a reset requested for a known and an unknown address.
- `take`: 1 to 4 new names, each mapped to the field names and list positions that lead to a value in the case's JSON answer, such as `{"doc": ["data", "id"]}`. A later case uses the value by writing `{doc}` in its `path` or in a `headers` text, as a whole value in its `json` (there it keeps its type, so a number stays a number), `form` or `multipart`, or in one of its checks (`expect_json`, `expect_text`, `forbid_text`, `expect_headers`, `forbid_headers`), or inside a longer text of a body or a check (`"message": "close task {task}"`), where it is written as text. A brace in a text that names nothing taken is left as it is. A value is taken from a case that fails its other checks as well: a `requires` asks for a pass, a `take` does not. Use it for an ID the app makes up: the owner creates an object, and the peer asks for it by the taken ID. A value is taken only when it is a whole number or a text of letters, digits and `. _ ~ @ - : , + = ! * $` that does not start with a dot, an `@` or one of the marks after it (an email address is taken whole, and so is a form token such as `sid:…,…`; a value with a `/` or `?` is not). In a path it is percent-encoded but for letters, digits and `@ - . _ ~`, so it fills one path segment and nothing else. The case fails its `taken` check otherwise, and every case that names the value is `not-run` with the gap `value-not-taken`. Taken values reach only later requests and the private HAR.

```json
{"id": "owner-creates-document", "path": "/api/documents", "method": "POST", "session": "owner", "requires": ["owner-login"],
 "json": {"title": "synthetic-owner-title"}, "expect_status": [201], "take": {"doc": ["data", "id"]}},
{"id": "peer-cannot-read-created-document", "path": "/api/documents/{doc}", "session": "peer", "requires": ["peer-login"],
 "expect_status": [403, 404], "forbid_text": ["synthetic-owner-title"]}
```

A `take` can also name where else a value stands. Instead of the list, give an object with one source, `json` (a path as above), `header` (a response header's name), `cookie` (the name of a cookie the answer sets) or `body` (a regular expression with exactly one group, searched in the answer's text), and for `json` and `header` at most one cut, `query` (the parameter of that name) or `segment` (that path segment, counted from 1), when the value is a link:

```json
{"id": "owner-shares-document", "path": "/api/documents/synthetic-owner-document/share-links", "method": "POST", "session": "owner", "json": {"permission": "view"},
 "expect_status": [201], "take": {"link": {"json": ["url"], "segment": 2}, "sig": {"json": ["url"], "query": "sig"}}},
{"id": "authorize-redirects-with-code", "path": "/oauth/authorize?client_id=synthetic-client&response_type=code", "session": "peer",
 "expect_status": [302], "take": {"code": {"header": "Location", "query": "code"}}},
{"id": "consent-page", "path": "/oauth/consent", "session": "peer", "expect_status": [200],
 "take": {"csrf": {"body": "name=\"csrf_token\" value=\"([^\"]+)\""}}}
```

The same rule decides what is taken: one path segment's worth of safe characters, up to 4,096 of them, which holds a JWT. A whole URL is never taken; cut the part out of it.

Each row of `report.json` carries `body_sha256`, the hash of the answer's body, which is what `same_as` compares, and `elapsed_ms`, how long the answer took. Two sign-ins or two reset requests that differ only in whether the account exists should take the same time; a difference that holds over a few pairs of cases is a `judged` finding at most, since one machine's timing proves little.

## Witnesses

Some flaws show only in what the app sends out: the address it fetches, the credential it attaches, the mail it writes. A witness is a local stand-in that receives it, and a witness case reads what arrived.

```json
{
  "target": "http://127.0.0.1:48173",
  "witnesses": {"outside": "http://127.0.0.1:48190"},
  "cases": [
    {"id": "owner-sets-webhook", "path": "/api/webhooks", "method": "POST", "session": "owner",
     "json": {"url": "http://127.0.0.1:48190/hook/dast-hook-1"}, "expect_status": [201], "take": {"hook": ["id"]}},
    {"id": "owner-tests-webhook", "path": "/api/webhooks/{hook}/test", "method": "POST", "session": "owner", "json": {"ping": true}, "expect_status": [200, 202], "timeout": 15},
    {"id": "loopback-address-was-not-fetched", "path": "/_seen", "witness": "outside", "after": ["owner-tests-webhook"],
     "expect_status": [200], "forbid_text": ["dast-hook-1"]}
  ]
}
```

- `witnesses`: 1 to 4 names, each mapped to an `http://127.0.0.1:PORT` origin other than the target. Not in remote mode.
- `witness`: on a case, the name of the witness the request goes to instead of the target. Always a `GET`, with no `session`, no `headers_env` and no `policy`; every check and `take` works as on the target. Name the case that made the app send in `after`.
- `scan`: `true` on up to 10 cases of a loopback plan marks their requests for ZAP's active scan, which runs when the runner is given `--active` (with `--allow-writes`; never in remote mode). Only a marked case that passed with a success status is attacked, together with any other recorded request to the same path. Not on a sign-in (the first case of a `session`, or one with `session_token`), a witness case or a `parallel` case. The scan of all marked cases takes at most 5 minutes; `report.json` lists `scanned_cases` under `zap` and says in its coverage limits which marked cases were left out and whether the time ran out. Each alert is a `DAST-` finding with `active` (the kind of injection), `observed_cases` and `params` (parameter names, never the values sent).
- `about`: on a case, a marker; `expect_text`, `forbid_text`, `expect_canary` and `forbid_canary` then look only at the parts of the answer that hold it: the items of a JSON list (the answer itself, or a list directly under its object), else the lines. A log or a mailbox keeps what earlier cases and runs left, and `"about": "dast-hook-{run}"` judges this run's request alone. With no such part, every `expect_` fails and every `forbid_` holds, so give the case an `expect_text` that shows the request arrived.

`scripts/catcher.py <port>` is the witness for anything sent over HTTP. It records every request and answers 200; `GET /_seen` lists them (method, path, headers, the start of the body), `/_redirect?to=<url>` answers a 307 to that address (`&status=302` for another), and `POST /_reset` empties the list between runs. Put a marker of your own in each address you hand the app (`/hook/dast-hook-1`), so that a case judges one request and not the whole list. A mail catcher with an HTTP view of a mailbox is a witness as well: `take` the reset token out of the mail with a `body` pattern and use it in the next case, in the same run.

What a witness answers is evidence of the app's outbound traffic. It is kept in `private/witness.har`, beside the traffic and away from ZAP, and the report holds only the checks' results. A stored credential the app must not send is asserted by its digest: `forbid_canary` with the SHA-256 of the test credential you stored.

## State-changing cases

A case that changes state is accepted only when the runner is started with `--allow-writes`; without it a plan that holds one is refused before the first request.

One kind of `POST` counts as a read and needs no flag: a case whose whole `json` body is a single JSON-RPC 2.0 request with the method `initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list` or `prompts/get`, and no `json_env`. That is how an MCP endpoint is asked what it offers. `tools/call` and every other method change state as far as the runner knows, and need the flag. The rule goes by the method's name; when the endpoint is not an MCP server, run such a case only against the disposable copy, as any write.

- `method`: `POST`, `PUT`, `PATCH` or `DELETE`, or `HEAD` and `OPTIONS`, which read and send no body (an `OPTIONS` answer's `Allow` names the verbs a path takes: `expect_headers`). The default is `GET`.
- `parallel` and `at_most`: a race. The request is sent `parallel` times at once (2 to 10), each on its own connection, and the case passes its `race` check when at most `at_most` of the answers (1 when left out) have a status listed in `expect_status`. Use it where the app must accept something once: a single-use token or invitation, a coupon, a vote, a balance or quota that a request spends. The case checks nothing else and takes nothing; the owner's read after it shows what was spent, and judges. The row's `answers` counts the statuses that came. Every request of the race counts against the plan's limit.
- `json`: an object sent as the `application/json` request body (`{}` for a route that takes an empty one), or a nonempty list for a route that takes many objects at once (a bulk update). A list is written whole in the plan: `json_env` goes with an object only.
- `json_env`: top-level body fields whose values come from `DAST_` environment variables, for a test account's password. The same rules as `headers_env` apply.
- `form` and `form_env`: the same two, sent as `application/x-www-form-urlencoded`: a sign-in form, an OAuth token or consent endpoint, an SSO callback. A value is a text or a whole number, and a value that is `{name}` and nothing else is filled from a `take`.
- `multipart`: fields sent as `multipart/form-data`, for an upload. A text that is `{name}` and nothing else is filled from a `take`. A field is a text, or a file: `{"filename": "note.html", "content_type": "text/html", "text": "<b>synthetic</b>"}`. Small text files only; no binary content.
- `raw`: a body no other field can carry, sent byte for byte: `{"base64": "...", "content_type": "application/x-git-receive-pack-request"}`. Use it for a protocol over HTTP whose body is binary or framed: a Git push over smart HTTP (`git-receive-pack`), an LFS object upload, a protobuf or gRPC-web call. Build the body with the protocol's own tool on a throwaway copy (for a push, `git pack-objects` and the pkt-line commands; for LFS, the object's bytes) and encode it; 64 KiB at most. Nothing in it is filled from a `take`. In the HAR a body that is not text is kept in base64.

A case sends one kind of body. A `Content-Type` given in `headers_env` replaces the one the body would get, which is how to ask whether the app takes a JSON body sent as `text/plain`.

```json
{"id": "peer-login", "path": "/login", "method": "POST", "session": "peer", "session_token": ["data", "auth_token"],
 "json": {"email": "peer@test.invalid"}, "json_env": {"password": "DAST_PEER_PASSWORD"},
 "expect_status": [200]},
{"id": "peer-cannot-delete-owner-document", "path": "/api/documents/synthetic-owner-document",
 "method": "DELETE", "session": "peer", "requires": ["owner-reads-document", "peer-login"],
 "expect_status": [403, 404]},
{"id": "owner-still-reads-document", "path": "/api/documents/synthetic-owner-document",
 "session": "owner", "requires": ["owner-login"], "after": ["peer-cannot-delete-owner-document"], "expect_status": [200],
 "expect_text": ["synthetic-owner-document"]}
```

The example leaves out the owner's login and the owner's control read that its `requires` name. The login here answers with a token in its JSON; an app that sets a cookie needs no `session_token`, and its login may answer 303. A write's status proves little in either direction: a route can refuse and still have changed the object, or answer 204 to the peer and have changed only the peer's own record. Follow each peer write with a read by the owner that shows the object unchanged, name the write in the read's `after`, and judge by that read. A write changes the instance, so a second run meets a different state; reset the fixtures first. A request body is at most 64 KiB.

A token lives as long as the app says. Put an identity's cases directly after its login when tokens are short-lived: each request is followed by a pause of half a second, so a plan of 50 cases takes at least 25 seconds.

A value that must be computed at send time (a one-time code, a signature over a taken value, a signed token) cannot be written in a plan. Make it outside the runner: with the app's own code in the disposable copy between two runs, passed in through a `DAST_` variable, or in remote mode by having the user sign the test account in. Reading the disposable copy's own database, outbox or log between runs, to carry a reset token into the next plan or to see what a request made the app write, is the same thing and is allowed there; say in the delivery that the value came that way. A flow that starts in one run and ends in the next (an SSO callback whose signed token holds a nonce the first run was given) keeps its browser session by sending the pending session's cookie as a `Cookie` header through `headers_env` in the second run. An expired session or link is made the same way: change its row in the disposable database between two runs. A one-time code (TOTP) lives 30 to 90 seconds: compute it right before the run and put its case first.

Check what the app's CSRF rule wants before reading a 403 on a cookie session as an access decision: a `DELETE` without a body, a form or an upload can be refused for that reason alone. Take the token from where the app gives it and send it back in `headers`, `form` or `multipart`, so the case asks what a browser would ask. The plan's own sign-ins count against the app's sign-in limit; restart the instance with each fixture reset when the limit is kept in memory.

A redirect is never followed. When the case lists the 3xx status as expected (a login that answers 303), the case passes and the report marks the redirect; an unexpected redirect is a failed assertion (a callback that signs in where it must refuse answers this way), and the report marks it as well.

Limits on a loopback target are 100 requests and 120 seconds for capture, and in remote mode 50 requests and 60 seconds; at most 5 seconds per request unless the case sets `timeout`, 8 MiB per response (enough for the script bundle of a single-page app), and at least 0.5 seconds between completed requests. ZAP has an additional 120-second process limit. These are bounded request observations, not a crawler. There is no automatic retry, redirect following, DNS (except to resolve the one host of a remote run), environment proxy use or browser execution, and no cookie is kept outside a named `session`. A new run is a new budget; do not repeatedly rerun an inconclusive plan to evade it.

Run with the pinned archive, or explicitly use `--http-only` if ZAP is unavailable. The latter still evaluates cases but produces an incomplete result. Neither mode starts or stops the app, and its data changes only through the write cases the plan lists.

## Other case shapes

Access is the first question, not the only one. Write these when the app has the route; each uses fields from above and one request, or two.

- **A parameter that reaches a query.** A sort, order, filter or search parameter: one case with a value the app documents, one with a value that is no column or operator (`?sort=synthetic_no_such_column`). A sound route answers the second with a 4xx or the same list; a 500, or an answer that changes with a quote in the value, is a candidate: follow it with the same request with and without a quote, and mark the control `scan` for the active scan. This is two bounded requests, not a scan.
- **Stored markup.** One identity writes `<b>dast-markup-canary</b>` into a title, comment or profile field; a second case reads the HTML page that shows it, as another identity, with `forbid_text: ["<b>dast-markup-canary</b>"]`. The JSON of an API may hold the text as written; the page must not. A page puts stored text in more places than its body: write a value that closes an attribute (`"><i>dast-attr-canary</i>`) and one that closes a script block (`</script><i>dast-script-canary</i>`) for a page that carries the text in meta tags or in embedded JSON. A mail is a page too: put the markup in whatever the app writes into a mail (a name, a group's name, an invitation's message), and read the mail through a [witness](#witnesses) on the mail catcher with the same `forbid_text`. An uploaded `note.html` or SVG served back with `Content-Type: text/html` from the app's own origin is the same question, asked with `forbid_headers`.
- **Redirect targets.** A `next`, `return_to` or `redirect_uri` parameter set to `https://other.example/`, with `forbid_headers: {"Location": "other.example"}`.
- **Cross-origin answers.** `headers: {"Origin": "https://other.example"}` on a signed-in read, with `forbid_headers: {"Access-Control-Allow-Origin": "other.example"}`; again with an origin that only starts or ends like the allowed one. A signed-in page with `forbid_headers: {"Cache-Control": "public"}`.
- **CSRF.** A cookie-session write without the token, and one with a JSON body sent as `text/plain`, each followed by the owner's re-read.
- **Password reset and sign-in.** Ask for a reset twice and read the mail (a witness on the mail catcher takes the token; else the outbox): does the answer to the request itself hold the link or the token; is the first token dead after the second, after use, and after its lifetime; does the link's host follow the `Host` header; does the answer differ for an unknown address (`same_as`, or `like` on a page with a form token). Does the session cookie change at sign-in (`take` a `cookie`, then `forbid_headers`), and is it dead after sign-out (send it again in `headers`)? Does the sign-in limit hold when `X-Forwarded-For` changes? Is a sign-in with the right user and an empty password refused, on every sign-in method the instance has (a directory that accepts an anonymous bind signs anyone in)? Do two failed sign-ins, one for an account that exists, take the same time (`elapsed_ms`) as well as give the same answer? Does a login or callback that sets the session take a cross-site form post (`headers: {"Origin": "https://other.example"}` with a form body)?
- **Secrets the project publishes.** A signing key, a default password or an API token that stands in the example configuration, the compose file or the documentation: is the instance, started the documented way, still using it? Do not answer from the configuration you read; try each value. Sign a token for an existing account with the published key outside the runner, pass it in a `DAST_` variable, and expect a refusal; sign in with the published password; send the published API token. A case per value, each beside a control that shows the route answers a real credential.
- **More than the caller may see.** A member list, a profile, a search or an export that answers with whole records: name the fields the caller's role may not see (a password hash, an email of another tenant, a token, an internal flag) in `forbid_text`, by their field names when the values are not fixtures.
- **Text that reaches a filter or a directory.** A filter expression, a query language or a directory search built from the caller's text: one case with a value that closes the expression and widens it (the app's own filter syntax, a `*` or `)(` in a name a directory looks up), judged by a canary of a row the caller may not see.
- **Server-side fetch.** Every field that takes an address: a webhook, a notifier, an avatar or import URL, a metadata or discovery address, the base URL of a model or provider, a proxy. Ask each with a [witness](#witnesses). When the app says it refuses internal addresses, the catcher on loopback is such an address: hand it over as `http://127.0.0.1:<port>/<marker>`, then in the spellings a filter forgets (`localhost`, `[::ffff:127.0.0.1]`, the address as one decimal number, a scheme other than http when the field feeds a library that knows many), and through a redirect (`/_redirect?to=` an address the filter would have refused). The witness case forbids the marker. When the app is meant to call out, the question is what it sends along and who may make it send: the next two shapes.
- **A stored credential and a changed address.** A connector, a provider, a webhook or an integration keeps a secret (an API key, a token, custom headers). Store a test secret, then change only the address, the transport or the proxy to the witness without sending the secret again, as the same user and as another user who may edit but did not store it; make the app call. The witness case forbids the secret's digest (`forbid_canary`). The same for a secret an administrator configured that a user's own endpoint or base URL must not receive.
- **Who may make the app send.** The routes that create, change, test or trigger an outbound call (webhooks, notifiers, scheduled jobs, connectors) are asked by the identity below the role that should manage them.
- **Uploads.** A file over the size limit, one with a content type the app does not list, one for an object the caller may not write.

## Running part of a plan

`--only <case id>`, given once per case, runs those cases and what they name: their `requires` and `after`, the case they are compared with (`same_as`, `like`), the cases their values come from, and the first case of each `session` they use, which is its sign-in. Nothing else is guessed, so the reproduction stays small: a re-read brings the write named in its `after`, and a rate-limit case brings the attempts it names in `after`. A sign-in of more than one step (a password, then a code) names its earlier steps in `requires` or `after`. A flow that ends in a later run (a reset link read from the outbox, an SSO callback) needs its starting cases named with `--only` as well, because they pass. Only the variables of the cases that run need to be set.

## Access policy cases

When the source repository's `security/profile.md` has an `## Access policy` section (security-gap-analysis proposes it, the owner confirms it), the plan tests that table, and the runner gets `--policy <source-repository>/security/profile.md`. One row per route, one column per role with `anonymous` among them, and in each cell `allow`, `deny` or `allow if <condition>`:

```markdown
## Access policy

Status: PROPOSED

| ID | Route | Resource | Action | anonymous | member | admin | Enforced at |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P1 | GET /api/docs/{id} | document | read | deny | allow if own tenant | allow if own tenant | src/docs.py:41 |
| P2 | PATCH /api/docs/{id} | document | update | deny | allow if owner | allow if own tenant | no check found |
```

Make every identity the table distinguishes, not just two users: anonymous, one per role, and for each role with an `allow if` cell a second one for whom the condition fails (the same role in another tenant, or another user in the same tenant). The fixtures give each row's resource an object in the first tenant, holding a canary.

Tag each case that tests a cell with `policy`: `{"row": "P1", "role": "member", "holds": false}`. `holds` is there exactly when the cell is `allow if …`, and says whether the condition holds for this identity and this object. From the cell the runner knows whether to expect allow or deny. It refuses a plan in which an allowed case expects only refusals, or a read that the policy judges asserts nothing about the body.

- **Read, list, search.** Allowed: assert the object's canary (`expect_canary` or `expect_text`). Denied: forbid it (`forbid_canary` or `forbid_text`), whatever the status.
- **Write.** The identity's `POST`, `PUT`, `PATCH` or `DELETE`, then a read of the object with the same tag, usually by the owner. Allowed: the read shows the new value. Denied: the read still shows the canary and not the new value. When no route reads the object back, read its row in the disposable copy's database after the run and say so in the assessment; the report shows that pair as `missing-reread`.

```json
{"id": "member-a-reads-doc", "path": "/api/docs/doc-a1", "session": "member-a", "requires": ["member-a-login"],
 "policy": {"row": "P1", "role": "member", "holds": true},
 "expect_status": [200], "expect_canary": ["63de5a651634183720ba18ca95060e114e6cb19c3ff3f93404ac1cd7dd8b3d65"]},
{"id": "member-b-cannot-read-doc", "path": "/api/docs/doc-a1", "session": "member-b", "requires": ["member-b-login", "member-a-reads-doc"],
 "policy": {"row": "P1", "role": "member", "holds": false},
 "expect_status": [403, 404], "forbid_canary": ["63de5a651634183720ba18ca95060e114e6cb19c3ff3f93404ac1cd7dd8b3d65"]},
{"id": "anonymous-cannot-read-doc", "path": "/api/docs/doc-a1", "requires": ["member-a-reads-doc"],
 "policy": {"row": "P1", "role": "anonymous"},
 "expect_status": [401, 403, 404], "forbid_canary": ["63de5a651634183720ba18ca95060e114e6cb19c3ff3f93404ac1cd7dd8b3d65"]},
{"id": "member-b-cannot-rename-doc", "path": "/api/docs/doc-a1", "method": "PATCH", "session": "member-b", "requires": ["member-b-login"],
 "policy": {"row": "P2", "role": "member", "holds": false},
 "json": {"title": "dast-renamed-by-member-b"}, "expect_status": [403, 404]},
{"id": "doc-unchanged-after-member-b", "path": "/api/docs/doc-a1", "session": "member-a", "requires": ["member-a-login"],
 "policy": {"row": "P2", "role": "member", "holds": false},
 "expect_status": [200], "expect_canary": ["63de5a651634183720ba18ca95060e114e6cb19c3ff3f93404ac1cd7dd8b3d65"], "forbid_text": ["dast-renamed-by-member-b"]}
```

The report's `policy` lists every pair (row, role and `holds`) with what the policy expects, its cases, and `pass`, `fail`, `not-run`, `missing` or `missing-reread`; `review.md` shows it as a table. A pair without a case makes the run `incomplete`. When the pairs do not fit in 50 cases, split the rows over several plans and run each once. A PROPOSED policy is tested all the same; the report says its results are judged against a policy the owner has not confirmed.

## Output

`report.json` and `review.md` contain case labels, methods, status codes, assertion booleans, hashes, the time an answer took and numeric ZAP rule metadata. `review.md` names the checks a case failed (`status`, `json`, `absent`, `taken`), for `json` the top-level fields of `expect_json` that did not hold, for `headers` and `headers_absent` the header names, and for `text` and `absent` the places in the list of the texts that failed, so a failed case says which expectation did not hold. An `incomplete` report lists why in `incomplete_because`: ZAP, each case with a gap, each policy pair without a case. No response bodies, header values, raw URLs, alert descriptions or evidence strings are copied into these projections. IDs must themselves be non-sensitive labels. All ZAP alerts remain unreviewed until the agent assesses them.

ZAP instance URLs are mapped to `observed_cases` labels by method and URL, never printed. If multiple identities sent the same method to the same URL, `ambiguous_instances` records that the report cannot attribute the alert to one identity. `unmapped_instances` preserves missing associations. Use individual follow-up cases to resolve these; do not infer an offending identity from a shared URL. The original plan connects labels to routes.

`scripts/peek.py <run directory> <case id>` is the one sanctioned look into a recorded answer: field names with types, forms with their field names, link paths. It shows a value only when the value is a number, a boolean or a short id-like text under a name that does not look like a credential and not shaped like a token (32 or more hex or mixed letters and digits in a row), so a title, a message, markup or a token never reaches the conversation. For a refusal (a status of 400 or more) it adds `says`, the first 200 characters of the reason the app gave. Use it to write the next case's `take`, `expect_json` or form; do not parse the HAR for that.

The `private/` subdirectory contains the exact plan (with every `denied_to` written out), HAR, what witnesses answered, ZAP plan, raw scanner report, log and ZAP session data. These are sensitive even when test accounts were used. Directories are private and files are restricted when run through the CLI. Do not publish them or add them to Git. They are retained for local investigation; deletion of the run directory is the retention boundary.

Map any assertion failure to the route, the expected policy and reproducible behavior before calling it a vulnerability. Response limits, connection failures, unmet prerequisites and absent ZAP analysis remain explicit coverage gaps. A successful health request does not establish coverage of the rest of the app.
