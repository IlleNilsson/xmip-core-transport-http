//! The header a keyed send carries its deduplication key in
//! (draft-ietf-httpapi-idempotency-key-header): a server that honors it
//! answers a repeated POST with the first one's outcome rather than acting
//! twice.

/// The header's name.
pub const IDEMPOTENCY_KEY: &str = "Idempotency-Key";

/// `key` as the header's value: a Structured Field string (RFC 8941
/// section 3.3.3), quoted, with `"` and `\` escaped. The Journey id a send
/// is keyed by is a UUID and needs neither.
#[must_use]
pub fn idempotency_key(key: &str) -> String {
    let mut value = String::with_capacity(key.len() + 2);
    value.push('"');
    for character in key.chars() {
        if matches!(character, '"' | '\\') {
            value.push('\\');
        }
        value.push(character);
    }
    value.push('"');
    value
}
