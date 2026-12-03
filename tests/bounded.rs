//! A Message many times a chunk's size is posted as it is read: it arrives
//! whole and in order, framed by its length, and what the send held stays
//! a few pieces of it, whatever its length (open problem 38, 2026-12-02;
//! the runtime's byte budget charges a send that streams six chunks, not
//! the Message).
//!
//! One test in a program of its own: the allocator's count is the whole
//! process's, so nothing runs beside it.

use transport::Transport;
use transport::made::Made;
use xmip_core_transport_http::{HttpTransport, fixture};

#[global_allocator]
static HELD: xcore::held::Counted = xcore::held::Counted;

/// The Message posted: 16 MiB.
const LENGTH: u64 = 16 * 1024 * 1024;

/// What the send, its connection and the far end may hold together,
/// however long the Message: a few pieces and their buffers.
const BOUND: usize = 1024 * 1024;

#[test]
fn a_message_far_larger_than_a_chunk_is_posted_as_it_is_read_in_bounded_memory() {
    let transport = HttpTransport::loopback();
    assert!(!transport.sending().gathered(), "{:?}", transport.sending());
    let sent = fixture::sent(LENGTH, |address, outgoing| {
        transport.send_from(&format!("http://{address}/orders"), outgoing)
    });
    println!(
        "http: {LENGTH} bytes posted, {} bytes held at most",
        sent.held
    );
    let drained = &sent.drained;
    assert_eq!(
        (drained.length, drained.digest),
        Made::digest(LENGTH),
        "whole and in order"
    );
    assert_eq!(
        drained.request.header_value("content-length"),
        Some(LENGTH.to_string().as_str()),
        "framed by its length before its first byte"
    );
    assert_eq!(sent.opens, 1, "read once");
    assert!(
        sent.held < BOUND,
        "{} bytes held while {LENGTH} were sent",
        sent.held
    );
}
