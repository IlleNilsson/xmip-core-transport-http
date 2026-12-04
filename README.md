# xmip-core-transport-http

HTTP transport: one request body is one Stream, with a reply channel; HTTP/2 or HTTP/1.1 per connection; HTTPS behind the tls feature. A technology of
[xmip-core-transport](https://github.com/IlleNilsson/xmip-core-transport), which
owns the direction-neutral `Transport` trait this crate implements (ADR-0010).

Lifted out of the capability crate on 2026-09-07, where it had lived as
`src/http` since 2026-08-27 waiting for this repository. The capability keeps
the trait, the error vocabulary and the shared wire helpers; nothing in it names
a protocol. The head a line-oriented protocol reads — lines, then a blank
line — left it on 2026-09-25 for `net::head` in
[xmip-core-library-net](https://github.com/IlleNilsson/xmip-core-library-net).

This crate holds what is the HTTP transport's own: the connection to an
endpoint, HTTPS through
[xmip-core-library-tls](https://github.com/IlleNilsson/xmip-core-library-tls),
a request taken off a connection and answered, and the judgment of a
status, which the technologies riding on HTTP share
(ADR-0044). The request and its answer — both halves, read by length,
chunks or the end — the RFC 1123 date a header carries, and the URL a
Location names are `net::http` and
`net::Endpoint` in
[xmip-core-library-net](https://github.com/IlleNilsson/xmip-core-library-net)
since 2026-09-25: one HTTP/1.1 codec, which the technologies riding on HTTP
call directly. This crate carried a second one, a third writer to send a
Stream and its own URL reader until then. Percent-encoding and the
authority are URI's, not HTTP's, and are read and written in
[xmip-core-library-net](https://github.com/IlleNilsson/xmip-core-library-net)
since 2026-09-24, where the identifiers and the form shape reach them too. What a vendor speaks
over it is the vendor's: the AWS Query API and `x-amz-date` are in
[xmip-core-transport-aws](https://github.com/IlleNilsson/xmip-core-transport-aws),
and a Service Bus namespace's answers in
[xmip-core-transport-azure](https://github.com/IlleNilsson/xmip-core-transport-azure).
They lived here from 2026-09-14 until the owner's ruling of 2026-09-22 moved
them, on 2026-09-24.

What signs a request is its mechanism's module's — Signature Version 4
[xmip-core-authenticate-aws-sigv4](https://github.com/IlleNilsson/xmip-core-authenticate-aws-sigv4),
Shared Key
[xmip-core-authenticate-azure-shared-key](https://github.com/IlleNilsson/xmip-core-authenticate-azure-shared-key),
the Shared Access Signature
[xmip-core-authenticate-azure-sas](https://github.com/IlleNilsson/xmip-core-authenticate-azure-sas)
— handed in by the build (ADR-0068, amendment 2026-12-04). `signed` is how
every technology riding on HTTP reaches them, once:

- **A Send Location** signs each request by `signed::Signer`: the request as
  `net::http::signing` writes it, under its scope, goes to the presenter of
  the identity it is handed, and what the presenter says goes in
  `Authorization`. A Location handed none sends unsigned.
- **A far end** hands the request it took, written the same way, to the
  `authenticate::admit::Admit` it is handed, by the mechanism its
  `Authorization` scheme names (`signed::admitted`), and serves only what is
  admitted.
- **The tests** of a technology riding on HTTP sign by the transport
  capability's stand-in presenter and admit by `fixture::admitting`, its far
  end; the signatures are tested in their modules.

Until 2026-12-04 Signature Version 4 was `xmip-core-transport-aws`'s, and
Shared Key and the Shared Access Signature `xmip-core-transport-azure`'s.

## A send streams its body

A Send Location's `POST` writes the Message as it is read from Xmip Storage
(`Transport::sending` says `Streamed`): its head goes first, framed by
`Content-Length`, the Message's length, which the runtime knows before its
first byte, and the body after it a piece at a time — on HTTP/1.1
(`net::http::exchange_kept`) and in HTTP/2's `DATA` as the windows allow
(`net::http2::Client::send_from`) — never gathered, so a send holds a few
pieces of a Message whatever its size, and the runtime's byte budget for
sends charges it six chunks (open problem 38; ADR-0018, amendment
2026-12-02). `endpoint::Connections::exchange_from` is that send for every
technology riding on HTTP, its body an `endpoint::Body`: a
`transport::Outgoing`, read from its start by each attempt, so a kept
connection that fails on reuse carries the request again on a new one;
`Connections::exchange` is the same over the bytes a request holds, one
code path. `fixture::drained` and `fixture::sent` are the far end a test
sends a Message far larger than a chunk to and the count of what the
process held meanwhile (`tests/bounded.rs`: 16 MiB posted, under a
mebibyte held). Until 2026-12-02 the client wrote a request whole, its
length counted from it, and this and every technology riding on HTTP
gathered the Message to send it.

## HTTP/2 or HTTP/1.1, per connection

Since 2026-09-25 the version is the connection's. `endpoint::open` offers
what its `Offer` says — `Http11`, nothing; `Agreed`, `h2` and `http/1.1`
by ALPN over TLS; `PriorKnowledge`, HTTP/2 in the clear too — and reports
what the server selected; in the clear it speaks HTTP/2 only where the
Location says so — `HttpTransport::speaking_h2c`, prior knowledge, since
RFC 9113 removed HTTP/1.1's `Upgrade` — and HTTP/1.1 otherwise. A request
served (`server::serve_one`, a Receive Location, the Loopback far end) is
answered in HTTP/2 where the connection opens with its preface, and in
HTTP/1.1 otherwise; the octets read to tell are read again. A connection
served for one request — a far end, `server::serve_one` — says so before
its answer — `Connection: close`, or a `GOAWAY` ahead of the HTTP/2
answer — so a client that keeps connections lets it go.
`server::serve_one_from` hands the answer the peer it serves, which AS2's
and AS4's origins name. `server::answer_on` does the same on a connection
already accepted, for a server that bounds its wait for a connection and
its reads apart — the observe capability's Prometheus scrape endpoint.
Each counts an HTTP/2 caller's frames in a span on the Clock its caller
hands it: a technology's far end the one its transport was timed by
(`Connections::clock`), a simulated service's session, which is no node's,
the operating system's (ADR-0068, amendment 2026-11-16); a test floods
PINGs either side of a span stepped on `xcore::clock::Stepped`
(`net::fixture::pinging`). HTTP/3 is open problem 30.

A Receive Location keeps what it serves on (`inbound::Inbound`, since
2026-09-27): its listener, bound as its transport is opened
(`Configured::listening`, which the runtime calls at startup phase 9, so
a node listens when it says it started and a port that is taken refuses
its start; on its first receive until 2026-11-16), and the connections
its callers keep, on the capability's `serving::Serving`.
Each receive takes the next request from whichever caller sends first —
HTTP/1.1 answered `Connection: keep-alive` unless the request said
`close`, HTTP/2 stream after stream on one connection, a pipelined
request taken from the buffer it was read into. Until then every receive
bound a listener of its own and answered one request with `Connection:
close`, so a sender's kept connection was used once and a request that
came between two receives was refused. AS2, AS4, Peppol, MSMQ, SNS's
subscription and Event Grid's webhook receive through it, each handing in
what it answers.

## The caller waits for the verdict

A request carrying a Stream is answered only after the runtime's whole
receive cycle (runtime-model section 5): `inbound::Inbound::next` hands back
what the technology heard and an `inbound::Reply`, which goes into the
arrival's acknowledgement (`Reply::acknowledgement`). The cycle ends in one
of three verdicts, and `HttpTransport` answers each by its status
(`server::status`, `server::verdict`), RFC 9110 section 15:

| Verdict | Status | The caller |
| --- | --- | --- |
| Accepted | `202 Accepted` | is done: the Stream is in Xmip's custody |
| Refused, Unidentified | `401 Unauthorized` | does not send it again unchanged |
| Refused, Forbidden | `403 Forbidden` | does not send it again unchanged |
| Refused, Unacceptable | `422 Unprocessable Content` | does not send it again unchanged |
| Failed | `503 Service Unavailable` | keeps the Stream and sends it again |

`202`, not `200`: Xmip has taken the Stream into custody and promised
nothing else. A technology riding on HTTP answers its own — an MDN, a
receipt — and takes these statuses where its protocol answers in HTTP's. The reply holds the connection for its answer
(`transport::answer::Answer`). Until the answer is written the connection is
busy (`transport::answer::Busy`, `serving::Open::busy`): it takes no next
request. A reply dropped unanswered shuts the connection, so a caller is
never left waiting. A
request that carries no Stream — a handshake — is answered at once
(`inbound::Heard::Answered`). One that is not the technology's message is
refused at the door (`inbound::Heard::Refused`): answered as the
connection's last, its caller turned away, and the receive goes on for the
others; a caller whose connection breaks or carries a malformed request is
let go the same way, and `Inbound::turned_away` hands every one to the
technology's `Transport::turned_away` for the runtime to audit (ADR-0018,
amendment 2026-11-13). A caller's turn — one request read whole — takes
at most the node's `[tuning] receive_turn`, a minute by default
(`Inbound::turning_within`), every read of it waiting only what is left:
a head sent in part and never ended, or a body a byte at a time, is cut
at its turn and its caller turned away (ADR-0018, amendment 2026-11-14).
Every technology riding on HTTP hands its `Inbound` the node's span, and
the node's Clock the turn is counted on (`Inbound::timed_by`, from
`Configured::timed_by`; ADR-0068, amendment 2026-11-15), which an HTTP/2
caller's frames in a span are counted on too. The
request body is read whole by `net::http`, within `net::MAX_BODY`, and
handed to the runtime as a reader over it.

## Connected once, not per request

`endpoint::Connections` keeps the connections a sender opened, per
endpoint — the transport capability's one session pool (`transport::Pool`),
holding HTTP connections — and every request after the first goes on the connection already
open: HTTP/1.1 kept alive — the request says no `Connection: close` — and
one HTTP/2 connection carrying stream after stream. `HttpTransport`, the
event wire, the observe capability's OTLP exporter and every technology
riding on HTTP hold one; a technology's transport hands its own to every
client it makes (`Client::sharing`), and the technologies offer `Http11`,
speaking HTTP/1.1 under their signatures unchanged. A connection is taken
for one request and put back after, so requests on several threads each
have one. One the far end closed meanwhile fails on reuse, and the request
goes again on a new connection: at least once. A kept connection holds
the socket beneath it, TLS or not, and is let go once the server has
closed it or, over HTTP/1.1, sent anything to it while it was idle
(`transport::pool::quiet`); the pool closes those before it opens another,
so a server gone for good holds no socket here. Until 2026-09-29 a
connection to a WebDAV far end at a new port every round was kept in
`CLOSE_WAIT` for good. `Connections::opened` says
how many were opened, and a test holds a hundred requests to one endpoint
to one connection, in either version. An HTTP/2 connection counts its
server's frames in a span on the Clock its `Connections` were handed
(`Connections::timed_by`, the node's where its transport was built on
one, every technology that sends over them handing on its own from
`Configured::timed_by`; the event wire and the OTLP exporter the one they
are made with, `EventWire::new` and `Exporter::start`, since 2026-11-17),
the operating system's otherwise. Until 2026-09-27 every request
connected, handshook TLS and said `Connection: close`, and every HTTP/2
request opened a connection of its own. `endpoint::connect` remains for a
session that holds its one connection itself: `WebDAV`'s, and a simulated
service pushing to its subscriber.

## The event capability's webhook

Since 2026-09-26 this transport carries the event capability's wire events
(ADR-0065 clause 3). `event_wire::EventWire` implements
[xmip-core-event](https://github.com/IlleNilsson/xmip-core-event)'s `Wire`,
and the HTTP protocol binding's rules are here, `event_wire::HttpEventRules`
(ADR-0065, amendment 2026-11-14): `ce-` headers, matched without regard to
case, each value percent-encoded where the binding says, through
`codec::percent`. The wire answers them (`Wire::rules`), the event crate
writes either mode over them, once, and the wire `POST`s what was written
— structured or binary mode — to the webhook
configured for the subscriber's Party, through `endpoint::Connections`,
TLS through the estate's own for `https://`. A 2xx is the
acknowledgement; 5xx, 408, 429 and a failed connection are retryable, any
other 4xx permanent (`status::judge`), and the resilience guards decide each
attempt: at least once. The identity presented is the bearer token
configured for the Party (ADR-0019 clause 3); a client certificate waits on
the estate's TLS offering a client identity. The connection to a webhook is
kept open between events, in either version, so an event costs one exchange
rather than a connect. The wire is made with the node's Clock
(`EventWire::new(clock)`; ADR-0068, amendment 2026-11-17), which an HTTP/2
webhook's frames in a span are counted on, and has no default: a test steps
`xcore::clock::Stepped` past the span while the webhook floods `PING`s
either side of it (`net::fixture::pinging::answering`), and sleeps for
nothing. `event_wire::carried` is the read side: a request a
receiving Xmip took, as `HttpEventRules` reads a `WireEvent` from.

Near, very near real time: the module's timing program, `tests/measured`
(run alone, after the rest), measures publish to the
webhook's receipt over 300 Events, round by round beside a plain wake
measured under the same load, the fastest of five
(`xcore::latency::Rounds`): under a millisecond beyond its two wakes, and
this process's processor time across it under a millisecond beyond the
plain wake's. The far end its kept-connection tests and its timing
program both stand up, `fixture::keeping`, is written once, behind the
`test-support` feature, never in a production build.

## The deduplication key

A keyed send (the key `Transport::send_from` is handed, `Outgoing::key`; built 2026-10-04) carries the Journey's identifier in the `Idempotency-Key` header of draft-ietf-httpapi-idempotency-key-header, written as the Structured Field string it defines: `Idempotency-Key: "<key>"` (`IDEMPOTENCY_KEY`, `idempotency_key`). Every attempt on one Journey carries the same key, so a server that honors the header answers a repeated POST with the first one's outcome rather than act on it twice; a server that does not ignores it. An unkeyed `send` carries no such header.

## The declaration

What a Location of this technology is configured with is two `const`s in its `declaration` module, `src/declaration.rs`, beside the code, which `Configured` reads (ADR-0064, amendment 2026-11-26): `declaration::SETTINGS`, `h2c` and `timeout`, and `SCHEMES`, `http` and `https`, which was the crate's own `SCHEMES` until then. Built with its `declaration` feature alone (`--no-default-features --features declaration`), the crate is those and nothing more: its code and every crate the code is built on are behind the default feature, and `tls` and `test-support`, which are code, turn the default on with them. So the library the surfaces load carries it without the code, through the gathering crate xmip-core-declaration (open problem 48), and the language server and the desktop suggest and check an HTTP Location's settings though no node in their process loaded the technology. A technology riding on HTTP takes http as a dependency of its code alone, so its own declaration builds none of HTTP's. `test/Declaration.Test.ps1` in the estate holds that the declaration builds nothing the transport capability does not.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`IlleNilsson/.github@v1`.

## The address alone

A Location is entered by its address (ADR-0064, amendment 2026-10-28): `http://` or `https://`, the scheme choosing this technology. A Send Location posts to the URL; `https://` brings TLS. It presents what it is handed in `Authorization` (`Configured::FRAMES`; ADR-0019 clause 3, amendments 2026-12-03 and 2026-12-04) as the identity's presenter says it, each presenter its mechanism's module's, handed in by the build: the Location's own secret, a password, in HTTP Basic (RFC 7617) for the address's user, `https://orders@host/in` (`Configured::OWN`); or a Party's `bearer` identity as its token (RFC 6750) or its `basic` identity for the user its value names, the first the Party declares. A bearer token is held to RFC 6750's `b64token` by `authenticate/bearer` before it goes out, never said where it is refused, as Google Cloud Storage's and Pub/Sub's are. A client certificate is not presented: a send's TLS presents none yet. A Receive Location listens at the address's authority, port 80 where it names none; `https://` would listen in TLS, which an HTTP receive does not terminate yet, so it is refused as it binds, in words naming the `http://` address to enter instead. `server::listen` is that rule for every technology riding on HTTP — AS2, AS4, Peppol's access point, MSMQ and WebDAV's far end bind through it under their own schemes, a bare `host:port` bound as it is — so none listens in the clear on a secure scheme (ADR-0033, amendment 2026-11-13; terminating TLS there is open problem 68).
