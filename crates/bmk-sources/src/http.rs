//! The few pieces of an HTTP/1.x answer the kit's clients read (Esplora, Bitcoin Core's REST and
//! RPC interfaces), in one place: where the header ends, its status, and its fields.

/// The end of an HTTP header (RFC 9112, section 2.1).
pub(crate) const HEADER_END: &[u8; 4] = b"\r\n\r\n";
/// The status of an answer that holds what was asked (RFC 9110, section 15.3.1).
pub(crate) const HTTP_OK: u16 = 200;
/// The status of a server whose work queue is full: the same request may pass a moment later
/// (RFC 9110, section 15.6.4).
pub(crate) const HTTP_SERVICE_UNAVAILABLE: u16 = 503;

/// An answer cut at the end of its header: the header as text and the body's bytes; `None` when
/// the answer holds no whole header.
pub(crate) fn split_answer(answer: &[u8]) -> Option<(String, &[u8])> {
    let header_end = answer.windows(HEADER_END.len()).position(|window| window == HEADER_END)?;
    let head = String::from_utf8_lossy(&answer[..header_end]).to_string();
    let body = &answer[header_end + HEADER_END.len()..];
    Some((head, body))
}

/// The status of a header (`HTTP/1.1 200 OK`), when its second word reads as one.
pub(crate) fn status_of(head: &str) -> Option<u16> {
    let status_word = head.split_whitespace().nth(1)?;
    status_word.parse().ok()
}

/// The values of every field of the header named `name` (case ignored), trimmed, in order.
pub(crate) fn field_values<'head>(head: &'head str, name: &'head str) -> impl Iterator<Item = &'head str> {
    head.lines().skip(1).filter_map(move |line| {
        let (field_name, value) = line.split_once(':')?;
        if !field_name.trim().eq_ignore_ascii_case(name) {
            return None;
        }
        Some(value.trim())
    })
}
