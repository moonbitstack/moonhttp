// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Why a field section or an instruction was refused (RFC 9204 §2.2, §4).
///
/// Each one is a connection error of its own kind in §6, because after it the two ends
/// no longer agree about the dynamic table and nothing further can be read.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Index(got~ : Int32)
  Exceeded(limit~ : Int32, got~ : Int32)
}

///|
/// A refusal prints as the fault it is.
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Malformed(m) => logger.write_string("Malformed(" + m + ")")
    Index(got~) => logger.write_string("Index(got=\{got})")
    Exceeded(limit~, got~) =>
      logger.write_string("Exceeded(limit=\{limit}, got=\{got})")
  }
}

///|
/// What went wrong, as one line: a caller that reports the fault under a code of its own — the
/// connection error that closes the stream it was read on — needs the reason without the shape.
pub fn Refused::detail(self : Refused) -> String {
  match self {
    Malformed(m) => m
    Index(got~) => "a table index of \{got}, which names no entry"
    Exceeded(limit~, got~) => "\{got}, past the limit of \{limit}"
  }
}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Refused with Show::{to_string, output}

///|
pub extend Refused with Eq::{not_equal, equal}

// QPACK's integers are RFC 7541 §5.1 unchanged (RFC 9204 §4.1.1), so the arithmetic is
// `moonvar`'s. What is this package's is how a refusal reads on a stream: a value still
// arriving is `None` and will be retried, a value past what an `Int` holds is a fault and
// will not improve by waiting.

///|
/// A prefix integer from the front of `input`, or `None` while it is still arriving.
fn partial(input : BytesView, prefix : Int32) -> (Int32, Int32)? raise Refused {
  try @prefix.decode(input, prefix~) catch {
    @prefix.Truncated(_) => None
    e => raise Malformed("a prefix integer: \{e}")
  } noraise {
    v => Some(v)
  }
}

///|
/// A prefix integer at `off`, where there is nothing more to wait for and truncation is
/// itself the fault.
fn reach(
  view : BytesView,
  off : Int32,
  prefix : Int32,
) -> (Int32, Int32) raise Refused {
  @prefix.decode(view, at=off, prefix~) catch {
    e => raise Malformed("a prefix integer: \{e}")
  }
}

// The QPACK static table (RFC 9204 Appendix A): 99 predefined (name, value) entries,
// index 0..98, that a field line can reference instead of spelling the header out. The
// entries are transcribed verbatim from the RFC. An encoder looks an exact (name,
// value) up for an indexed field line, or a name alone for a literal-with-name-
// reference; a decoder reads an entry back by index.

///|
/// The 99 static-table entries in index order (RFC 9204 Appendix A).
let ascii_table : Array[(String, String)] = [
  (":authority", ""),
  (":path", "/"),
  ("age", "0"),
  ("content-disposition", ""),
  ("content-length", "0"),
  ("cookie", ""),
  ("date", ""),
  ("etag", ""),
  ("if-modified-since", ""),
  ("if-none-match", ""),
  ("last-modified", ""),
  ("link", ""),
  ("location", ""),
  ("referer", ""),
  ("set-cookie", ""),
  (":method", "CONNECT"),
  (":method", "DELETE"),
  (":method", "GET"),
  (":method", "HEAD"),
  (":method", "OPTIONS"),
  (":method", "POST"),
  (":method", "PUT"),
  (":scheme", "http"),
  (":scheme", "https"),
  (":status", "103"),
  (":status", "200"),
  (":status", "304"),
  (":status", "404"),
  (":status", "503"),
  ("accept", "*/*"),
  ("accept", "application/dns-message"),
  ("accept-encoding", "gzip, deflate, br"),
  ("accept-ranges", "bytes"),
  ("access-control-allow-headers", "cache-control"),
  ("access-control-allow-headers", "content-type"),
  ("access-control-allow-origin", "*"),
  ("cache-control", "max-age=0"),
  ("cache-control", "max-age=2592000"),
  ("cache-control", "max-age=604800"),
  ("cache-control", "no-cache"),
  ("cache-control", "no-store"),
  ("cache-control", "public, max-age=31536000"),
  ("content-encoding", "br"),
  ("content-encoding", "gzip"),
  ("content-type", "application/dns-message"),
  ("content-type", "application/javascript"),
  ("content-type", "application/json"),
  ("content-type", "application/x-www-form-urlencoded"),
  ("content-type", "image/gif"),
  ("content-type", "image/jpeg"),
  ("content-type", "image/png"),
  ("content-type", "text/css"),
  ("content-type", "text/html;charset=utf-8"),
  ("content-type", "text/plain"),
  ("content-type", "text/plain;charset=utf-8"),
  ("range", "bytes=0-"),
  ("strict-transport-security", "max-age=31536000"),
  ("strict-transport-security", "max-age=31536000;includesubdomains"),
  ("strict-transport-security", "max-age=31536000;includesubdomains;preload"),
  ("vary", "accept-encoding"),
  ("vary", "origin"),
  ("x-content-type-options", "nosniff"),
  ("x-xss-protection", "1; mode=block"),
  (":status", "100"),
  (":status", "204"),
  (":status", "206"),
  (":status", "302"),
  (":status", "400"),
  (":status", "403"),
  (":status", "421"),
  (":status", "425"),
  (":status", "500"),
  ("accept-language", ""),
  ("access-control-allow-credentials", "FALSE"),
  ("access-control-allow-credentials", "TRUE"),
  ("access-control-allow-headers", "*"),
  ("access-control-allow-methods", "get"),
  ("access-control-allow-methods", "get, post, options"),
  ("access-control-allow-methods", "options"),
  ("access-control-expose-headers", "content-length"),
  ("access-control-request-headers", "content-type"),
  ("access-control-request-method", "get"),
  ("access-control-request-method", "post"),
  ("alt-svc", "clear"),
  ("authorization", ""),
  (
    "content-security-policy", "script-src 'none';object-src 'none';base-uri 'none'",
  ),
  ("early-data", "1"),
  ("expect-ct", ""),
  ("forwarded", ""),
  ("if-range", ""),
  ("origin", ""),
  ("purpose", "prefetch"),
  ("server", ""),
  ("timing-allow-origin", "*"),
  ("upgrade-insecure-requests", "1"),
  ("user-agent", ""),
  ("x-forwarded-for", ""),
  ("x-frame-options", "deny"),
  ("x-frame-options", "sameorigin"),
]

///|
/// The static table as fields, in the index order Appendix A gives them. Unlike HPACK's,
/// QPACK's static table is indexed from zero (RFC 9204 §3.1).
pub let static_table : Array[@header.Header] = {
  let out : Array[@header.Header] = []
  for e in ascii_table {
    out.push(@header.Header::of(e.0, e.1))
  }
  out
}

///|
/// The entry at `index`, or `None` when the index names nothing.
pub fn entry(index : Int32) -> @header.Header? {
  if index < 0 || index >= static_table.length() {
    None
  } else {
    Some(static_table[index])
  }
}

///|
/// The index of the first entry whose name and value both match, for an indexed field
/// line; `None` if no entry matches exactly.
pub fn find(name : Bytes, value : Bytes) -> Int32? {
  for i = 0; i < static_table.length(); i = i + 1 {
    let e = static_table[i]
    if e.name == name && e.value == value {
      return Some(i)
    }
  }
  None
}

///|
/// The index of the first entry whose name matches (regardless of value), for a
/// literal field line with a name reference; `None` if no entry has the name.
pub fn find_name(name : Bytes) -> Int32? {
  for i = 0; i < static_table.length(); i = i + 1 {
    if static_table[i].name == name {
      return Some(i)
    }
  }
  None
}

// The QPACK Encoded Field Section Prefix (RFC 9204 §4.5.1): every field section opens with
// a Required Insert Count and a Base. The Required Insert Count states how many dynamic
// inserts the section depends on; it is transmitted modulo 2*MaxEntries (§4.5.1) and the
// decoder reconstructs the absolute value from the number of inserts it has already seen
// (§4.5.1.1), which lets a fixed-width field survive the dynamic table wrapping around. The
// Base anchors the section's relative indices and is carried as a sign bit plus a delta from
// the Required Insert Count. This prefix is what a field-line decoder reads before it can
// resolve any dynamic-table reference.

///|
/// The number of entries that fit in a table of `capacity` bytes at the 32-byte minimum
/// entry size — `MaxEntries` in RFC 9204 §4.5.1.1.
pub fn max_entries(capacity : Int32) -> Int32 {
  capacity / 32
}

///|
/// Encode a field-section prefix (RFC 9204 §4.5.1): the Required Insert Count transmitted
/// modulo `2*max_entries`, then the Base as a sign bit (0 when `base >= req_insert_count`)
/// plus the delta.
pub fn prefix(
  req_insert_count : Int32,
  base : Int32,
  max_entries : Int32,
) -> Bytes {
  let enc_ric = if req_insert_count == 0 {
    0
  } else {
    req_insert_count % (2 * max_entries) + 1
  }
  let buf = Buffer()
  buf.write_bytesview(@prefix.encode(enc_ric, prefix=8, flags=0))
  if base >= req_insert_count {
    buf.write_bytesview(
      @prefix.encode(base - req_insert_count, prefix=7, flags=0),
    )
  } else {
    buf.write_bytesview(
      @prefix.encode(req_insert_count - base - 1, prefix=7, flags=0x80),
    )
  }
  buf.to_bytes()
}
