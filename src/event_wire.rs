//! Wire events over HTTP, as the standard they follow (`CloudEvents` 1.0)
//! binds them: the webhook the event capability forwards a
//! subscription to (ADR-0065 clause 3), and the read side a receiving
//! Xmip turns a request back into an event with.
//!
//! **The HTTP protocol binding's rules are here** ([`HttpEventRules`], 1.0.2):
//! an attribute's header is `ce-` and its name, matched without regard to
//! case as HTTP matches names, and its value percent-encoded where the
//! binding says. The two modes over them are `xmip-core-event`'s, once
//! (`event::binding::Rules`). This file puts the [`Carried`] they write
//! where the binding puts it — a `POST` whose body is the body, whose
//! `Content-Type` is the content type, and whose `ce-` headers are the
//! attributes — and takes it back off a request the same way. The request
//! goes out through this transport's own exchange, HTTP/2 or HTTP/1.1 as
//! the connection agrees, TLS through the estate's own where the webhook
//! is `https://` (the `tls` feature).
//!
//! The answer is judged as every answer HTTP gets is ([`status::judge`]):
//! 2xx acknowledged; 5xx, 408 and 429 retryable; any other 4xx permanent,
//! because the webhook will say it again. A connection that fails is
//! retryable as the socket says. The resilience guards decide each
//! attempt: at least once.
//!
//! **The identity presented** is configured per Party, as ADR-0019 clause
//! 3 has a Send side present the identity configured for the Party it
//! reaches, and applied with HTTP's own mechanism: a bearer token in
//! `Authorization`. A client certificate is the other way HTTP presents
//! one, and waits on the estate's TLS offering a client identity.
//!
//! **Connected once, not per event.** The wire keeps its connections in
//! the transport's [`Connections`]: over HTTP/1.1 the connection to a
//! webhook stays open between events, and over HTTP/2 one connection
//! carries event after event, so an event costs one exchange and not a
//! connect — which on loopback is half of it. A webhook that answers
//! `Connection: close` is connected to afresh next time; one that closed a
//! kept connection meanwhile is connected to afresh at once, the event
//! sent again: at least once. An HTTP/2 webhook's frames in a span are
//! counted on the Clock the wire is made with, the node's (ADR-0068,
//! amendment 2026-11-17).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use codec::percent::{decode_strict, encode_keeping};
use event::EventError;
use event::binding::{Carried, Rules};
use event::wire::Wire;
use net::Endpoint;
use net::http::Request;
use transport::error::Result;
use xcore::{Clock, Failure, PartyId};

use crate::endpoint::{Connections, Offer};
use crate::status;

/// The prefix an attribute's header carries on HTTP.
pub const PREFIX: &str = "ce-";

/// The HTTP protocol binding's rules: `ce-` headers, matched without
/// regard to case, and each value percent-encoded where the binding says.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HttpEventRules;

impl Rules for HttpEventRules {
    fn prefix(&self) -> &'static str {
        PREFIX
    }

    /// The name after `ce-` in any case: HTTP's header names are.
    fn attribute<'h>(&self, header: &'h str) -> Option<&'h str> {
        let (head, name) = header.split_at_checked(PREFIX.len())?;
        head.eq_ignore_ascii_case(PREFIX).then_some(name)
    }

    /// Space, `"`, `%` and anything outside printable ASCII
    /// percent-encoded (HTTP binding section 3.1.3.2), and nothing else.
    fn escaped<'v>(&self, value: &'v str) -> Cow<'v, str> {
        if value.bytes().all(plain) {
            Cow::Borrowed(value)
        } else {
            Cow::Owned(encode_keeping(value, plain))
        }
    }

    /// The escapes read back, a `%` that two hex digits do not follow
    /// refused, and the bytes they make held to UTF-8.
    fn unescaped<'v>(&self, value: &'v str) -> std::result::Result<Cow<'v, str>, EventError> {
        if !value.contains('%') {
            return Ok(Cow::Borrowed(value));
        }
        let bytes =
            decode_strict(value.as_bytes()).map_err(|error| EventError::new(error.to_string()))?;
        String::from_utf8(bytes)
            .map(Cow::Owned)
            .map_err(|_| EventError::new("a header that is not UTF-8 once decoded"))
    }
}

/// A byte a header value carries as it is.
fn plain(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte) && !matches!(byte, b'"' | b'%')
}

/// Where one Party's events are posted, and what is presented there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Webhook {
    endpoint: Endpoint,
    authorization: Option<String>,
    h2c: bool,
}

impl Webhook {
    /// The webhook at `url`: `https://` or `http://`, a path, a query.
    ///
    /// # Errors
    /// Where `url` is not an HTTP URL.
    pub fn new(url: &str) -> Result<Self> {
        Ok(Self {
            endpoint: Endpoint::parse(url)?,
            authorization: None,
            h2c: false,
        })
    }

    /// Present `authorization` in `Authorization`, as the identity's
    /// presenter said it — `Bearer <token>`, held to RFC 6750's `b64token`
    /// by `authenticate/bearer` — and as it is.
    #[must_use]
    pub fn authorized(mut self, authorization: impl Into<String>) -> Self {
        self.authorization = Some(authorization.into());
        self
    }

    /// Speak HTTP/2 to an `http://` webhook by prior knowledge.
    #[must_use]
    pub const fn speaking_h2c(mut self) -> Self {
        self.h2c = true;
        self
    }

    /// The request that carries `carried` here.
    fn request(&self, carried: &Carried) -> Request {
        let mut request =
            Request::new("POST", self.endpoint.path()).header("Host", &self.endpoint.authority());
        if let Some(media) = &carried.content_type {
            request = request.header("Content-Type", media);
        }
        for (name, value) in &carried.headers {
            request = request.header(name, value);
        }
        if let Some(authorization) = &self.authorization {
            request = request.header("Authorization", authorization);
        }
        request.body(&carried.body)
    }
}

/// The HTTP wire: each Party's webhook, and the connections kept open to
/// them.
pub struct EventWire {
    webhooks: BTreeMap<PartyId, Webhook>,
    timeout: Option<Duration>,
    connections: Connections,
}

impl EventWire {
    /// A wire configured for no Party yet, an HTTP/2 webhook's frames in a
    /// span counted on `clock`, the node's.
    #[must_use]
    pub fn new(clock: &Arc<dyn Clock>) -> Self {
        Self {
            webhooks: BTreeMap::new(),
            timeout: None,
            connections: Connections::new().timed_by(clock),
        }
    }

    /// Post `party`'s events to `webhook`.
    #[must_use]
    pub fn to(mut self, party: PartyId, webhook: Webhook) -> Self {
        self.webhooks.insert(party, webhook);
        self
    }

    /// Give up on a webhook that does not connect or answer within
    /// `timeout`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

impl Wire for EventWire {
    fn rules(&self) -> &dyn Rules {
        &HttpEventRules
    }

    /// One `POST` to the Party's webhook, a 2xx its acknowledgement.
    fn carry(&self, party: PartyId, carried: &Carried) -> std::result::Result<(), Failure> {
        let webhook = self.webhooks.get(&party).ok_or_else(|| {
            Failure::permanent(format!("no webhook is configured for Party {party}"))
        })?;
        let answer = self.connections.exchange(
            &webhook.endpoint,
            self.timeout,
            Offer::agreed(webhook.h2c),
            &webhook.request(carried),
        )?;
        status::judge(
            "the webhook",
            answer,
            |answer| answer.reason.clone(),
            |_| false,
        )?;
        Ok(())
    }
}

/// What `request` carries, for [`HttpEventRules`] to read a `WireEvent`
/// from: its `Content-Type` as the content type, every other header as it
/// came, its body.
#[must_use]
pub fn carried(request: &Request) -> Carried {
    Carried {
        content_type: request.header_value("content-type").map(str::to_string),
        headers: request
            .headers
            .iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("content-type"))
            .cloned()
            .collect(),
        body: request.body.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::fixture::pinging::answering;
    use net::http::Response;
    use net::http2::Limits;
    use xcore::clock::Stepped;

    /// The operating system's Clock: a wire's and a webhook's that no test
    /// steps, as no node's.
    fn system() -> Arc<dyn Clock> {
        Arc::new(xcore::SystemClock)
    }

    #[test]
    fn a_carried_event_is_its_request_and_its_request_the_carried_event() {
        let carried = Carried {
            content_type: Some("application/json".to_string()),
            headers: vec![("ce-id".to_string(), "a%20b".to_string())],
            body: b"{}".to_vec(),
        };
        let webhook = Webhook::new("http://127.0.0.1:1/hooks/events?code=1")
            .expect("a URL")
            .authorized("Bearer t0ken");
        let request = webhook.request(&carried);
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/hooks/events?code=1");
        assert_eq!(request.header_value("authorization"), Some("Bearer t0ken"));
        let back = super::carried(&request);
        assert_eq!(back.content_type, carried.content_type);
        assert_eq!(back.body, carried.body);
        assert!(
            back.headers
                .contains(&("ce-id".to_string(), "a%20b".to_string()))
        );
    }

    #[test]
    fn a_kept_connection_the_webhook_closed_is_replaced_and_the_event_sent_again() {
        let (listener, address) = transport::socket::bind_tcp("127.0.0.1:0").expect("bind");
        let timeout = Some(Duration::from_secs(2));
        // Says it keeps the connection, then closes it after each answer.
        let far_end = std::thread::spawn(move || {
            (0..2)
                .map(|_| {
                    crate::server::serve_one(&listener, timeout, system(), |request| {
                        let kept = Response::new(202).header("Connection", "keep-alive");
                        (request.body.clone(), kept)
                    })
                })
                .collect::<Vec<_>>()
        });
        let webhook = Webhook::new(&format!("http://{address}/hook")).expect("a URL");
        let wire = EventWire::new(&system())
            .to(PartyId::new(1), webhook)
            .timing_out_after(Duration::from_secs(2));
        for body in [b"one", b"two"] {
            let carried = Carried {
                body: body.to_vec(),
                ..Carried::default()
            };
            wire.carry(PartyId::new(1), &carried).expect("carried");
        }
        let served = far_end.join().expect("served");
        let bodies: Vec<Vec<u8>> = served.into_iter().map(|body| body.expect("one")).collect();
        assert_eq!(bodies, [b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn a_party_with_no_webhook_is_refused_for_good_and_an_unreachable_one_is_retried() {
        let webhook = Webhook::new("http://127.0.0.1:1/hook").expect("a URL");
        let wire = EventWire::new(&system())
            .to(PartyId::new(1), webhook)
            .timing_out_after(Duration::from_secs(1));
        let refused = wire
            .carry(PartyId::new(2), &Carried::default())
            .expect_err("no webhook");
        assert!(!refused.retryable);
        assert!(refused.message.contains("no webhook"), "{refused}");
        let unreachable = wire
            .carry(PartyId::new(1), &Carried::default())
            .expect_err("nothing listens");
        assert!(unreachable.retryable, "{unreachable}");
        assert!(Webhook::new("hook.example/x").is_err(), "not HTTP");
    }

    #[test]
    fn a_webhook_s_frames_in_a_span_are_counted_on_the_clock_the_wire_was_made_with() {
        // A webhook speaking HTTP/2 sends two runs of three fifths of the
        // PINGs a span allows while the event waits for its answer:
        // carried where a span passed on the clock between them, and
        // refused, the connection calmed, on a clock that never moved.
        let pings = u64::from(Limits::DEFAULT.control_frames) * 3 / 5;
        let timeout = Some(Duration::from_secs(5));
        for passed in [true, false] {
            let clock = Arc::new(Stepped::default());
            let stepped = Arc::clone(&clock);
            let (listener, address) = transport::socket::bind_tcp("127.0.0.1:0").expect("bind");
            let far_end = std::thread::spawn(move || {
                let (stream, _) = transport::socket::accept_tcp(&listener, timeout).expect("one");
                stream.set_read_timeout(timeout).expect("a bound read");
                let between = move || {
                    if passed {
                        stepped.pass(Limits::DEFAULT.span);
                    }
                };
                answering(stream, pings, Box::new(between));
            });
            let webhook = Webhook::new(&format!("http://{address}/hook"))
                .expect("a URL")
                .speaking_h2c();
            let handed: Arc<dyn Clock> = clock;
            let wire = EventWire::new(&handed)
                .to(PartyId::new(1), webhook)
                .timing_out_after(Duration::from_secs(5));
            let carried = Carried {
                body: b"one".to_vec(),
                ..Carried::default()
            };
            let answered = wire.carry(PartyId::new(1), &carried);
            drop(wire);
            far_end.join().expect("far end");

            assert_eq!(answered.is_ok(), passed, "{passed}: {answered:?}");
            let calmed = answered
                .err()
                .is_some_and(|why| why.message.contains("PING and SETTINGS frames"));
            assert_eq!(calmed, !passed, "{passed}");
        }
    }
}
