#![forbid(unsafe_code)]

//! Streams that arrive as HTTP request bodies. One request is one Stream.
//!
//! The pushed case **with a reply channel**, which is the distinction that
//! matters to custody: the caller is still holding the connection open, so a
//! Contract failure can be answered rather than only audited. UDP cannot do
//! that, and the two behave differently at the gate for that reason alone.
//!
//! ```text
//! endpoint.rs   a connection to an `http://` or `https://` endpoint, TLS
//!               behind the `tls` feature, the version it speaks, and the
//!               connections a sender keeps between requests
//! server.rs     taking one request off a connection, HTTP/2 or HTTP/1.1,
//!               and serving one to a technology's session
//! idempotency.rs
//!               the header a keyed send carries its deduplication key in
//! inbound.rs    what a Receive Location keeps between receives: its
//!               listener, and the connections its callers keep open,
//!               answered request after request
//! signed.rs     a request signed by the identity a Location presents,
//!               and a signed request admitted at a far end
//! status.rs     the judgment of an answer's status, for the
//!               technologies that ride on HTTP
//! event_wire.rs
//!               the event capability's webhook and the HTTP binding's
//!               rules: a `WireEvent` posted as the binding says, and read
//!               back off a request
//! ```
//!
//! **HTTP/2 or HTTP/1.1, per connection.** A Send Location offers `h2`
//! and `http/1.1` by ALPN over TLS and speaks what the server selects; in
//! the clear it speaks HTTP/2 only where it is configured to
//! ([`HttpTransport::speaking_h2c`], prior knowledge — RFC 9113 removed
//! the `Upgrade`), and HTTP/1.1 otherwise. A Receive Location, and the
//! Loopback far end, serve either: a connection that opens with HTTP/2's
//! preface is answered in HTTP/2. The technologies riding on HTTP send
//! through [`endpoint::Connections`] offering HTTP/1.1 alone, and speak it
//! through `net::http` unchanged. Every sender keeps its connections
//! between requests: one per endpoint while the far end keeps it.
//!
//! The request and its answer, both halves, and the exchange of one for
//! the other are `net::http`'s and `net::http2`'s, and the URL a Location
//! names is read by `net::Endpoint`, in `xmip-core-library-net`: one codec
//! per version for the transport, the technologies riding on it and the
//! capabilities that ask a service beside them. This crate carried a
//! second HTTP/1.1 codec, which refused
//! a chunked answer, a third writer to send a Stream, and its own URL
//! reader, `HttpTarget`, until 2026-09-25.
//!
//! `message` and `endpoint` moved here from the object-store transports on
//! 2026-09-09, where each had carried an identical copy; the header dates
//! and the judgment followed on 2026-09-14. The date left on 2026-09-28
//! for `net::http::date`, below every crate that writes a header. A technology that rides on
//! HTTP shares HTTP's helpers through the http technology, never by copying
//! a sibling's file and never by importing a sibling (ADR-0044).
//! Percent-encoding came with them and left on 2026-09-24 for
//! `xmip-core-library-net`, beside the authority, where the identifier and
//! the form shape that also write it reach it; a technology riding on HTTP
//! calls `codec::percent` directly.
//!
//! What one vendor speaks over HTTP is that vendor's, not HTTP's: Signature
//! Version 4 and the AWS Query API, and Azure's Shared Access Signature and
//! the answers of a Service Bus namespace, came here on 2026-09-14 and left
//! on the owner's ruling of 2026-09-22 for `xmip-core-transport-aws` and
//! `xmip-core-transport-azure`, which ride on this crate. The signatures
//! left those on 2026-12-04 for their mechanisms' modules
//! (`xmip-core-authenticate-aws-sigv4`, `-azure-shared-key`, `-azure-sas`;
//! ADR-0068): a request is signed, and a signed request admitted, through
//! the presenting and admitting traits, here, once ([`signed`]).
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod endpoint;
#[cfg(feature = "default")]
pub mod event_wire;
#[cfg(any(test, feature = "test-support"))]
pub mod fixture;
#[cfg(feature = "default")]
pub mod idempotency;
#[cfg(feature = "default")]
pub mod inbound;
#[cfg(feature = "default")]
pub mod server;
#[cfg(feature = "default")]
pub mod signed;
#[cfg(feature = "default")]
pub mod status;

#[cfg(feature = "default")]
use std::net::TcpListener;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
use transport::error::Result;
#[cfg(feature = "default")]
use transport::listening::Listening;
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::{ArrivalIdentity, Arrived, Configured, Directions, Form, Frame, Taken, Transport};

#[cfg(feature = "default")]
use endpoint::{Connections, Offer};
#[cfg(feature = "default")]
use inbound::{Heard, Inbound};
#[cfg(feature = "default")]
use net::http::Request;
#[cfg(feature = "default")]
use net::{Endpoint, Schemes};

#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

#[cfg(feature = "default")]
pub use idempotency::{IDEMPOTENCY_KEY, idempotency_key};

#[cfg(feature = "default")]
#[derive(Clone)]
pub struct HttpTransport {
    /// Where a Receive Location listens: the address it was entered with,
    /// or a bare `host:port` a program gives.
    bind: String,
    timeout: Option<Duration>,
    h2c: bool,
    /// The connections kept to the endpoints this sends to.
    connections: Connections,
    /// The listener a Receive Location keeps, and its callers' connections.
    inbound: Inbound,
    /// The identity a Send Location is handed, read at each request: its
    /// own secret, a Party's or Xmip's own (ADR-0019 clause 3).
    presenting: Option<transport::Presenting>,
}

#[cfg(feature = "default")]
impl HttpTransport {
    #[must_use]
    pub fn new(bind: impl Into<String>) -> Self {
        Self {
            bind: bind.into(),
            timeout: None,
            h2c: false,
            connections: Connections::new(),
            inbound: Inbound::new(),
            presenting: None,
        }
    }

    /// Speak HTTP/2 to an `http://` endpoint by prior knowledge (`h2c`),
    /// where the service is known to; over TLS the version is agreed by
    /// ALPN whatever this says.
    #[must_use]
    pub const fn speaking_h2c(mut self) -> Self {
        self.h2c = true;
        self
    }

    /// Bind at the address the Location was entered with and report the
    /// address actually assigned: `http://` in the clear, `https://`
    /// refused as asking for TLS ([`server::listen`]).
    ///
    /// Binding to port 0 lets the operating system choose, which is what a test
    /// wants and what an operator never does.
    ///
    /// # Errors
    ///
    /// Where the address asks for TLS, is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        server::listen(&self.bind, &Schemes::HTTP)
    }

    /// Take one request from an already-bound listener and answer it, its
    /// HTTP/2 frames in a span counted on the Clock the transport was timed
    /// by.
    ///
    /// # Errors
    ///
    /// As [`server::accept_one`].
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Taken> {
        let clock = std::sync::Arc::clone(self.connections.clock());
        server::accept_one(listener, self.timeout, clock)
    }
}

#[cfg(feature = "default")]
impl Transport for HttpTransport {
    fn name(&self) -> &'static str {
        "http"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::answer::ONE_AT_A_TIME
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("the listener waits for a request")
    }

    /// The next request from whichever caller sends first, on the
    /// listener bound as the transport was opened (`Configured::listening`)
    /// and kept. The caller waits for
    /// the verdict (`server::status`): `202 Accepted` once the receive
    /// cycle accepted the body; `401`, `403` or `422` where it refused it,
    /// by why, so the caller does not send it again unchanged; `503 Service
    /// Unavailable` where Xmip could not complete the cycle, so the caller
    /// sends it again. The body is read whole, within `net::MAX_BODY`.
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        let ((request, peer), reply) = self.inbound.next(self.timeout, |request, peer| {
            Heard::Waiting((request, peer))
        })?;
        let reply =
            reply.ok_or_else(|| transport::error::protocol_error("a request answered unheard"))?;
        Ok(vec![server::arrived(
            request,
            peer,
            reply.acknowledgement(server::verdict),
        )])
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Streamed(
            "the request's body is written as it is read, its Content-Length the Message's",
        )
    }

    /// The key goes in the `Idempotency-Key` header
    /// (draft-ietf-httpapi-idempotency-key-header), as its Structured
    /// Field string: a server that honors the header answers a repeated
    /// POST with the first one's outcome rather than acting twice.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        self.post(target, &outgoing)
    }

    /// The callers turned away at their own connection: a head past its
    /// bound, a request that is not HTTP, a read past the timeout.
    fn turned_away(&self) -> transport::Turned {
        self.inbound.turned_away()
    }
}

#[cfg(feature = "default")]
impl HttpTransport {
    /// The `Authorization` a send to `target` carries, its secret read now:
    /// what the identity it is handed says, for the user the address names,
    /// `https://orders@host/in`, on the channel `https://` protects; none
    /// where it is handed none (ADR-0019 clause 3, amendment 2026-12-04).
    ///
    /// # Errors
    /// The secret is not set, cannot be read or is no password, or its
    /// presenter refuses it: a bearer token that is no `b64token`.
    fn authorization(&self, endpoint: &Endpoint, target: &str) -> Result<Option<String>> {
        let named = net::Target::under(declaration::SCHEMES, target);
        let user = named.and_then(|named| named.user()).unwrap_or_default();
        let channel = transport::Channel::protected_if(endpoint.secure());
        let (presenting, framed) = (self.presenting.as_ref(), Frame::Authorization);
        transport::presenting::said_in(presenting, framed, &user, &channel, "http")
    }

    /// The one send: `outgoing` posted to `target` as it is read, never
    /// gathered, under its key where it has one.
    fn post(&self, target: &str, outgoing: &transport::Outgoing<'_>) -> Result<()> {
        let endpoint = Endpoint::parse(target)?;
        let mut request = Request::new("POST", endpoint.path())
            .header("Host", &endpoint.authority())
            .header("Content-Type", "application/octet-stream");
        if let Some(key) = outgoing.key() {
            request = request.header(IDEMPOTENCY_KEY, &idempotency_key(key));
        }
        if let Some(authorization) = self.authorization(&endpoint, target)? {
            request = request.header("Authorization", &authorization);
        }

        // The connect is bounded as well as the reads. This was a bare
        // connect until 2026-09-21, which waits on the operating system's
        // schedule, and longer still on a machine out of ephemeral ports.
        let offer = Offer::agreed(self.h2c);
        let answer =
            self.connections
                .exchange_from(&endpoint, self.timeout, offer, &request, outgoing)?;

        status::judge(
            "the server",
            answer,
            |answer| answer.reason.clone(),
            |_| false,
        )
        .map(|_| ())
    }
}

#[cfg(feature = "default")]
impl Configured for HttpTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// The whole address: a Send Location's is the URL it posts to, and a
    /// Receive Location's scheme says whether it would listen in TLS.
    fn own_terms(address: &str) -> &str {
        address
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// A Receive Location listens at the address's authority, the scheme's
    /// port where it names none; `https://` asks for TLS, which a receive
    /// does not terminate yet ([`HttpTransport::bind`]).
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let mut transport = Self::new(address);
        if settings.optional_boolean("h2c") == Some(true) {
            transport = transport.speaking_h2c();
        }
        Ok(transport)
    }

    /// A Party's credential in `Authorization`, as its mechanism's presenter
    /// says it; a send's TLS presents no client certificate.
    const FRAMES: &'static [Frame] = &[Frame::Authorization];

    /// The Location's own secret: a password for the address's user,
    /// `https://user@host/path`, in HTTP Basic (RFC 7617).
    const OWN: &'static [Form] = &[Form::new(Frame::Authorization, "Basic")];

    /// What the identity a Send Location is handed says, sent with each
    /// request; a Receive Location presents nothing.
    fn presenting(mut self, presenting: transport::Presenting) -> Result<Self> {
        self.presenting = Some(presenting);
        Ok(self)
    }

    /// Each caller's turn on a Receive Location taking at most `turn`.
    fn turning_within(mut self, turn: Duration) -> Self {
        self.inbound = self.inbound.turning_within(turn);
        self
    }

    /// Each caller's turn, and an HTTP/2 peer's frames in a span, both
    /// ways, counted on `clock`.
    fn timed_by(mut self, clock: &std::sync::Arc<dyn xcore::Clock>) -> Self {
        self.inbound = self.inbound.timed_by(clock);
        self.connections = self.connections.timed_by(clock);
        self
    }

    /// The listener every receive takes from, bound at the address the
    /// Location was entered with ([`HttpTransport::bind`]), and where it is.
    fn listening(&self) -> Result<Option<&str>> {
        self.inbound.bound(|| self.bind()).map(Some)
    }
}

#[cfg(feature = "default")]
impl HttpTransport {
    /// Both ends on this machine: an ephemeral local port, the loopback
    /// timeout on the accept, the connect and the reads.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0").timing_out_after(LOOPBACK_TIMEOUT)
    }
}

#[cfg(feature = "default")]
impl Loopback for HttpTransport {
    /// The peer, and the request line: what every request says of its
    /// sender before any header does (`server::arrived`).
    fn arrival_identity(&self) -> ArrivalIdentity {
        server::REQUEST
    }

    /// A bound listener waiting for its one request.
    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        let transport = self.clone();
        Ok(Box::new(Listening::new(
            move |listener: &TcpListener| transport.accept_one(listener),
            self.bind()?,
        )))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self::loopback().send(&format!("http://{address}/round-trip"), payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcore::settings::Applies;

    #[test]
    fn http_declares_its_settings_and_reads_through_them() {
        use xcore::settings::Given;
        assert_eq!(HttpTransport::SETTINGS.problems(), Vec::<String>::new());
        let given = [
            ("h2c".to_string(), Given::Boolean(true)),
            ("timeout".to_string(), Given::Text("3s".to_string())),
        ];
        let built = HttpTransport::open("0.0.0.0:8080", Applies::Send, &given).expect("built");
        assert!(built.h2c);
        assert_eq!(built.timeout, Some(Duration::from_secs(3)));
        let Err(refused) = HttpTransport::open("0.0.0.0:8080", Applies::Receive, &given) else {
            panic!("a Receive Location speaks no h2c of its own");
        };
        assert!(refused.message.contains("\"h2c\""), "{}", refused.message);
    }

    #[test]
    fn an_address_listens_at_its_authority_and_https_says_tls() {
        let plain = HttpTransport::open("HTTP://127.0.0.1:0", Applies::Receive, &[]).expect("http");
        let (_, at) = plain.bind().expect("listens");
        assert!(at.starts_with("127.0.0.1:"), "{at}");
        let secure =
            HttpTransport::open("https://127.0.0.1:0", Applies::Receive, &[]).expect("https");
        let refused = secure.bind().expect_err("no TLS termination yet");
        assert!(!refused.retryable, "{refused}");
        assert!(
            refused
                .message
                .starts_with("https://127.0.0.1:0/ asks for TLS"),
            "{refused}"
        );
        assert!(
            refused
                .message
                .ends_with("enter it as http://127.0.0.1:0/ to listen in the clear"),
            "{refused}"
        );
    }

    #[test]
    fn a_receive_location_listens_once_opened_and_a_taken_port_refuses_it() {
        // The owner, 2026-11-16, *Bind at open*: built, it binds nothing;
        // opened to listen, a caller's first connect is taken.
        let entered = "http://127.0.0.1:0/orders";
        let receiver = HttpTransport::open(entered, Applies::Receive, &[]).expect("built");
        assert_eq!(receiver.inbound.address(), None, "building binds nothing");
        let address = receiver
            .listening()
            .expect("bound")
            .expect("listens")
            .to_string();
        drop(std::net::TcpStream::connect(&address).expect("taken on its first connect"));
        let again = format!("http://{address}/orders");
        let taken = HttpTransport::open(&again, Applies::Receive, &[]).expect("built");
        let refused = taken.listening().expect_err("another holds it");
        let port = address.rsplit_once(':').expect("a port").1;
        let named = format!("binding the listener at {address}: port {port} is taken");
        assert!(refused.message.starts_with(&named), "{refused}");
    }

    #[test]
    fn http_round_trip_carries_the_body_and_the_path() {
        let receiver = HttpTransport::new("127.0.0.1:0");
        let (listener, address) = receiver.bind().expect("binding");

        let sender = std::thread::spawn(move || {
            HttpTransport::new("127.0.0.1:0")
                .send(&format!("http://{address}/orders"), b"<order/>")
                .expect("sending");
        });

        let arrived = receiver.accept_one(&listener).expect("accepting");
        sender.join().expect("the sending thread panicked");

        assert_eq!(arrived.bytes, b"<order/>");
        assert!(arrived.origin_uri.starts_with("http://127.0.0.1:"));
        assert!(arrived.origin_uri.ends_with("/orders"));
    }

    #[test]
    fn every_receive_takes_from_one_kept_listener_and_one_kept_connection() {
        // Until 2026-09-27 each receive bound a listener of its own and
        // answered `Connection: close`, so a sender's second request found
        // nothing listening at the address its first had reached.
        const ROUNDS: usize = 10;
        let receiver = HttpTransport::loopback();
        let address = receiver.listening().expect("bound").expect("listens");
        let target = format!("http://{address}/orders");
        let sender = std::thread::spawn(move || {
            let sender = HttpTransport::loopback();
            for round in 0..ROUNDS {
                sender
                    .send(&target, &[u8::try_from(round).expect("small")])
                    .expect("sent");
            }
            sender.connections.opened()
        });
        for round in 0..ROUNDS {
            let arrived = receiver.receive().expect("received").remove(0);
            let taken = arrived.taken().expect("accepted");
            assert_eq!(taken.bytes, [u8::try_from(round).expect("small")]);
        }
        assert_eq!(
            sender.join().expect("sender"),
            1,
            "one connection for every send"
        );
        assert_eq!(receiver.inbound.open(), 1);
    }

    #[test]
    fn a_received_request_carries_its_peer_method_target_query_and_headers() {
        use context::property::{HTTP_METHOD, HTTP_QUERY_PREFIX, HTTP_URI, PEER_ADDRESS};
        let receiver = HttpTransport::loopback();
        let address = receiver.listening().expect("bound").expect("listens");
        let at = Endpoint::parse(&format!("http://{address}/orders")).expect("parsed");
        let caller = std::thread::spawn(move || {
            let request = Request::new("POST", at.path())
                .query("tenant", "c1")
                .header("Host", &at.authority())
                .header("Authorization", "Bearer t-1")
                .body(b"order");
            Connections::new()
                .exchange(&at, Some(LOOPBACK_TIMEOUT), Offer::Http11, &request)
                .expect("answered")
                .status
        });
        let mut arrived = receiver.receive().expect("received").remove(0);
        let observed: Vec<(&str, &str)> = arrived
            .observed()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let peer = observed.iter().find(|(name, _)| *name == PEER_ADDRESS);
        assert!(
            peer.is_some_and(|(_, at)| at.starts_with("127.0.0.1:")),
            "{observed:?}"
        );
        assert!(observed.contains(&(HTTP_METHOD, "POST")), "{observed:?}");
        assert!(
            observed.contains(&(HTTP_URI, "/orders?tenant=c1")),
            "{observed:?}"
        );
        let tenant = format!("{HTTP_QUERY_PREFIX}tenant");
        assert!(observed.contains(&(tenant.as_str(), "c1")), "{observed:?}");
        let headers = arrived.take_headers();
        assert_eq!(headers.protocol(), "http");
        assert!(
            headers
                .fields()
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("authorization")
                    && *value == xcore::ScalarValue::Text("Bearer t-1".into())),
            "{headers:?}"
        );
        arrived.taken().expect("accepted");
        assert_eq!(caller.join().expect("caller"), 202);
    }

    #[test]
    fn a_failed_cycle_answers_503_a_refused_one_4xx_by_why_and_an_accepted_one_202() {
        use transport::Refusal;
        let receiver = HttpTransport::loopback();
        let address = receiver.listening().expect("bound").expect("listens");
        let at = Endpoint::parse(&format!("http://{address}/orders")).expect("parsed");
        let caller = std::thread::spawn(move || {
            let connections = Connections::new();
            let request = Request::new("POST", at.path())
                .header("Host", &at.authority())
                .body(b"order");
            [0; 5].map(|_| {
                connections
                    .exchange(&at, Some(LOOPBACK_TIMEOUT), Offer::Http11, &request)
                    .expect("answered")
                    .status
            })
        });
        let failed = receiver.receive().expect("received").remove(0);
        assert!(failed.defers());
        failed.failed().expect("failed");
        for why in [
            Refusal::Unidentified,
            Refusal::Forbidden,
            Refusal::Unacceptable,
        ] {
            let refused = receiver.receive().expect("sent again").remove(0);
            refused.refused(why).expect("refused");
        }
        let again = receiver.receive().expect("sent again").remove(0);
        assert_eq!(again.taken().expect("accepted").bytes, b"order");
        assert_eq!(caller.join().expect("caller"), [503, 401, 403, 422, 202]);
    }

    #[test]
    fn the_loopback_far_end_serves_http_2_and_http_1_1_alike() {
        for sender in [
            HttpTransport::loopback(),
            HttpTransport::loopback().speaking_h2c(),
        ] {
            let far = HttpTransport::loopback().far_end().expect("far end");
            let address = far.address().to_string();
            let taking = std::thread::spawn(move || far.take_one());
            sender
                .send(&format!("http://{address}/round-trip"), b"UNA:+.? '")
                .expect("sent");
            let arrived = taking.join().expect("thread").expect("arrived");
            assert_eq!(arrived.bytes, b"UNA:+.? '");
            assert!(arrived.origin_uri.ends_with("/round-trip"));
        }
    }

    #[test]
    fn an_http_target_without_a_scheme_is_rejected() {
        let failure = HttpTransport::new("127.0.0.1:0")
            .send("example.com/orders", b"")
            .expect_err("no scheme");

        assert!(!failure.retryable);
    }

    #[cfg(not(feature = "tls"))]
    #[test]
    fn https_without_the_tls_feature_says_so_rather_than_sending_in_the_clear() {
        // The failure that matters. Silently downgrading to http would put a
        // Party's data on the wire unencrypted because a build flag was
        // missing.
        let receiver = HttpTransport::new("127.0.0.1:0");
        let (_listener, address) = receiver.bind().expect("binding");

        let failure = HttpTransport::new("127.0.0.1:0")
            .send(&format!("https://{address}/orders"), b"secret")
            .expect_err("no tls in this build");

        assert!(failure.message.contains("tls"));
        assert!(!failure.retryable);
    }

    /// The `Authorization` a loopback receiver saw on a send presenting
    /// `presenting` to its address as the user `user`, unanswered.
    fn authorization_seen(presenting: transport::Presenting, user: &str) -> Option<String> {
        let receiver = HttpTransport::loopback();
        let address = receiver.listening().expect("bound").expect("listens");
        let sender = HttpTransport::loopback()
            .presenting(presenting)
            .expect("kept");
        let target = format!("http://{user}@{address}/in");
        let posting = std::thread::spawn(move || sender.send(&target, b"order"));
        let mut arrived = receiver.receive().expect("received").remove(0);
        let headers = arrived.take_headers();
        drop(arrived);
        let _ = posting.join().expect("thread");
        headers
            .fields()
            .iter()
            .find_map(|(name, value)| match value {
                xcore::ScalarValue::Text(text) if name.eq_ignore_ascii_case("authorization") => {
                    Some(text.clone())
                }
                _ => None,
            })
    }

    /// The Location's own secret goes out in `Basic` for the address's
    /// user, as its presenter says it: the encoding is the basic module's,
    /// which its own tests hold (ADR-0068, amendment 2026-12-04).
    #[test]
    fn a_send_presents_its_locations_password_in_basic() {
        use transport::secured::Kept;
        let kept = std::sync::Arc::new(Kept::default());
        let password = Kept::drawn();
        kept.set("partner-x.http", xcore::SecretKind::Password, &password);
        let own = kept.presenting_in("partner-x.http", HttpTransport::OWN);
        assert_eq!(
            authorization_seen(own, "orders"),
            Some(format!("Basic {password}"))
        );
    }

    /// A Party's identity goes out in `Authorization` as its presenter
    /// says it — a `bearer` one in `Bearer`, a `basic` one in `Basic` — and
    /// neither secret is said (ADR-0019, clause 3, amendment 2026-12-04).
    #[test]
    fn a_partys_credential_is_presented_as_said_and_never_said_otherwise() {
        use transport::secured::Kept;
        const BEARER: &[transport::Form] = &[transport::Form::new(
            transport::Frame::Authorization,
            "Bearer",
        )];
        let kept = std::sync::Arc::new(Kept::default());
        let token = Kept::drawn();
        kept.set("party-x.token", xcore::SecretKind::Password, &token);
        let presenting = kept.party("party-x", &[(BEARER, "party-x", "party-x.token")]);
        assert!(
            !format!("{presenting:?}").contains(&token),
            "{presenting:?}"
        );
        assert_eq!(
            authorization_seen(presenting, "orders"),
            Some(format!("Bearer {token}"))
        );

        let password = Kept::drawn();
        kept.set("party-x.basic", xcore::SecretKind::Password, &password);
        let basic = (HttpTransport::OWN, "party-x-user", "party-x.basic");
        assert_eq!(
            authorization_seen(kept.party("party-x", &[basic]), "orders"),
            Some(format!("Basic {password}"))
        );
    }

    #[test]
    fn a_round_hands_the_arrival_who_sent_it() {
        // `Loopback::round` holds the far end's arrival to what
        // `arrival_identity` says it carries.
        let taken = HttpTransport::loopback()
            .round(b"who sent this")
            .expect("a round");
        assert_eq!(taken.bytes, b"who sent this");
        assert!(!taken.observed.is_empty(), "{taken:?}");
    }
}
