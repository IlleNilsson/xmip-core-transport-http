//! A request signed by the identity a Location presents, and a signed
//! request admitted at a far end: the HTTP framing of a mechanism that
//! signs each request — AWS's Signature Version 4, Azure's Shared Key and
//! Shared Access Signature — written once for every technology riding on
//! HTTP (ADR-0068, amendment 2026-12-04; the owner, 2026-12-04: *Each
//! authentication should be in its module aka repo*).
//!
//! Neither side computes a signature. A technology hands its presenter the
//! request as `net::http::signing` writes it, under the scope it is signed
//! for, and puts what the presenter says in `Authorization` ([`Signer`]). A
//! far end hands the request it took, written the same way, to the
//! [`Admit`] it is handed, the mechanism named by the `Authorization`
//! scheme, and serves it only where it is admitted ([`admitted`]).

use net::Endpoint;
use net::http::Request;
use net::http::signing::challenge;
use transport::admit::{Admit, Answer, Opening};
use transport::error::{Result, TransportError, protocol_error};
use transport::{Channel, Frame, Presenting, Step};

/// The identity a Location presents in `Authorization`, each request signed
/// as it goes: the one way a technology riding on HTTP signs one.
#[derive(Clone, Debug)]
pub struct Signer {
    presenting: Option<Presenting>,
    own: String,
    channel: Channel,
    technology: &'static str,
}

impl Signer {
    /// The identity `presenting` holds, where the Location is handed one,
    /// going out from `technology` to `endpoint`, its channel protected
    /// where the endpoint is `https://`; `own` is what the Location's
    /// settings name beside its own secret — an access key ID, an account,
    /// a shared access policy. A Location handed nothing sends its requests
    /// unsigned, as an anonymous client does.
    #[must_use]
    pub fn new(
        presenting: Option<Presenting>,
        own: &str,
        endpoint: &Endpoint,
        technology: &'static str,
    ) -> Self {
        let channel = Channel::protected_if(endpoint.secure());
        Self {
            presenting,
            own: own.to_string(),
            channel,
            technology,
        }
    }

    /// Whether it signs: whether the Location is handed an identity.
    #[must_use]
    pub const fn signs(&self) -> bool {
        self.presenting.is_some()
    }

    /// `request` signed under `scope`, its body `length` bytes, held on it
    /// or written after it as it is read: with `Authorization`, the secret
    /// read now, where the Location is handed an identity; as it is where
    /// it is handed none.
    ///
    /// # Errors
    ///
    /// Permanent, in words never saying the secret, where the identity goes
    /// out in no `Authorization` form, its secret is not set or of another
    /// kind, its presenter refuses or signs nothing, or `scope` is not one
    /// line.
    pub fn sign(&self, scope: &str, request: Request, length: u64) -> Result<Request> {
        let Some(presenting) = &self.presenting else {
            return Ok(request);
        };
        let Some((held, form)) = presenting.framed(Frame::Authorization) else {
            return Err(TransportError::permanent(format!(
                "{} goes out in no form of {}, which {} carries",
                presenting.whose(),
                Frame::Authorization,
                self.technology
            )));
        };
        let signing = challenge(scope, &request, length)?;
        let mut exchange = held.exchange(form, &self.own, &self.channel, self.technology)?;
        let Step::Send(said) = exchange.step(&signing)? else {
            return Err(TransportError::permanent(format!(
                "the identity by the secret '{}' signs nothing in {form}",
                held.secured().name()
            )));
        };
        Ok(request.header("Authorization", said.text()?))
    }
}

/// The user `admit` admits `request` as: its `Authorization` handed to the
/// mechanism its scheme names, opened on `channel`, with the request
/// written as it was signed under `scope`. What a far end serves a request
/// on; it never checks a signature itself.
///
/// # Errors
///
/// A protocol error, in the words the mechanism or the gates refused it in,
/// where the request carries no `Authorization`, is signed by a mechanism
/// the far end does not take, or is refused.
pub fn admitted(
    admit: &dyn Admit,
    scope: &str,
    request: &Request,
    channel: Channel,
) -> Result<String> {
    let authorization = request
        .header_value("authorization")
        .ok_or_else(|| protocol_error("a request with no Authorization"))?;
    let scheme = authorization
        .split_once(' ')
        .map_or(authorization, |(scheme, _)| scheme);
    let Some(mut admitting) = admit.exchange(scheme, &Opening::on(channel)) else {
        return Err(protocol_error(format!(
            "a request signed by {scheme}, which this far end does not take"
        )));
    };
    let length = u64::try_from(request.body.len()).unwrap_or(u64::MAX);
    match admitting.step(&challenge(scope, request, length)?) {
        Answer::Admitted { user, .. } => Ok(user),
        Answer::Refused(why) => Err(protocol_error(why)),
        _ => Err(protocol_error(format!(
            "{scheme} asked for more than the signed request"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::fixture::admitting;
    use transport::secured::Kept;
    use transport::{Form, Frame};
    use xcore::SecretKind;

    const FORM: Form = Form::new(Frame::Authorization, "StandIn");
    const FORMS: &[Form] = &[FORM];

    fn endpoint() -> Endpoint {
        Endpoint::parse("http://blob.local").expect("an endpoint")
    }

    fn request() -> Request {
        Request::new("PUT", "/probe/in.edi")
            .header("Host", "blob.local")
            .body(b"UNA")
    }

    fn kept(value: &str) -> Arc<Kept> {
        let kept = Arc::new(Kept::default());
        kept.set("partner-x.key", SecretKind::Password, value);
        kept
    }

    fn signer(kept: &Arc<Kept>) -> Signer {
        let presenting = kept.presenting_in("partner-x.key", FORMS);
        Signer::new(Some(presenting), "acct", &endpoint(), "http")
    }

    #[test]
    fn a_request_signed_by_the_identity_is_admitted_by_a_far_end_holding_its_secret() {
        let kept = kept("drawn-key");
        let signed = signer(&kept).sign("", request(), 3).expect("signed");
        assert_eq!(
            signed.header_value("authorization"),
            Some("StandIn drawn-key")
        );
        let gate = admitting(FORM, "acct", "drawn-key");
        let user = admitted(gate.as_ref(), "", &signed, Channel::clear()).expect("admitted");
        assert_eq!(user, "acct");
        kept.set("partner-x.key", SecretKind::Password, "rotated");
        let rotated = signer(&kept).sign("", request(), 3).expect("signed");
        let refused =
            admitted(gate.as_ref(), "", &rotated, Channel::clear()).expect_err("another secret");
        assert!(refused.message.contains("acct"), "{refused}");
        assert!(!refused.message.contains("rotated"), "{refused}");
    }

    #[test]
    fn a_far_end_refuses_an_unsigned_request_and_a_scheme_it_does_not_take_in_words() {
        let unsigned = Signer::new(None, "", &endpoint(), "http");
        assert!(!unsigned.signs());
        let request = unsigned.sign("", request(), 3).expect("as it is");
        assert_eq!(request.header_value("authorization"), None);
        let gate = admitting(FORM, "acct", "drawn-key");
        let refused = admitted(gate.as_ref(), "", &request, Channel::clear()).expect_err("none");
        assert!(refused.message.contains("no Authorization"), "{refused}");
        let other = request.header("Authorization", "Bearer token");
        let refused = admitted(gate.as_ref(), "", &other, Channel::clear()).expect_err("other");
        assert!(refused.message.contains("Bearer"), "{refused}");
        assert!(!refused.message.contains("token"), "{refused}");
    }

    #[test]
    fn an_identity_in_no_authorization_form_and_a_scope_of_two_lines_are_refused() {
        let kept = kept("drawn-key");
        let read_as_held = Signer::new(
            Some(kept.presenting("partner-x.key")),
            "acct",
            &endpoint(),
            "http",
        );
        let refused = read_as_held.sign("", request(), 3).expect_err("no form");
        assert!(refused.message.contains("Authorization"), "{refused}");
        let refused = signer(&kept)
            .sign("eu-north-1\r\ns3", request(), 3)
            .expect_err("two lines");
        assert!(refused.message.contains("line break"), "{refused}");
    }
}
