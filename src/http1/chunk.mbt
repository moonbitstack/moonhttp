// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// How the body is delimited, from the fields (RFC 9112 §6).
///
/// A message carrying both a `Content-Length` and a chunked `Transfer-Encoding` is
/// refused: §6.1 says the length must be ignored, but two parsers disagreeing about
/// which to believe is exactly how a request is smuggled, so neither is believed.
fn framing(
  fields : Array[@header.Header],
  request : Bool,
) -> Body raise Refused {
  let chunked = delimited(fields, request)
  // A response whose last coding is not `chunked` runs until the connection closes (§6.3).
  if !chunked && !request && find(fields, "transfer-encoding") is Some(_) {
    return Closed
  }
  let mut length = -1
  let mut seen = 0
  for f in fields {
    if f.name == ascii("content-length") {
      seen = seen + 1
      let n = digits(f.value)
      if n < 0 {
        raise Smuggled("a Content-Length that is not a number")
      }
      if seen > 1 && n != length {
        raise Smuggled("two different Content-Length fields")
      }
      length = n
    }
  }
  if chunked && seen > 0 {
    raise Smuggled("both a Content-Length and a chunked Transfer-Encoding")
  }
  if chunked {
    return Chunked
  }
  if seen > 0 {
    return if length == 0 { Empty } else { Sized(length) }
  }
  let _ = request
  Empty
}

///|
/// Whether the `Transfer-Encoding` field lines end in `chunked` (RFC 9112 §6.1). The list is read
/// as a list, so `xchunked` is not `chunked`, and `chunked` twice is refused. A request whose body
/// nothing delimits is refused too, and a coding this does not implement is the 501 §6.1 asks for.
fn delimited(
  fields : Array[@header.Header],
  request : Bool,
) -> Bool raise Refused {
  let codings : Array[String] = []
  for f in fields {
    if f.name == ascii("transfer-encoding") {
      for part in text(f.value[:]).to_lower().split(",") {
        let coding = part.trim(chars=" \t").to_owned()
        if coding != "" {
          codings.push(coding)
        }
      }
    }
  }
  guard codings.last() is Some(last) else {
    if fields.iter().any(f => f.name == ascii("transfer-encoding")) {
      raise Smuggled("an empty Transfer-Encoding")
    }
    return false
  }
  if codings[:codings.length() - 1].iter().any(c => c == "chunked") {
    raise Smuggled("chunked applied more than once, or not last")
  }
  if last != "chunked" {
    if request {
      raise Smuggled("a transfer coding that does not delimit the body")
    }
    return false
  }
  if request && codings.length() > 1 {
    raise Coding("a transfer coding this does not implement")
  }
  true
}

///|
/// A field value as a non-negative count, or `-1` when it is not one.
///
/// A leading sign, a space or a second number are all refused: a `Content-Length`
/// of `+5` or `5, 5` is how two parsers are made to disagree.
fn digits(v : Bytes) -> Int32 {
  if v.length() == 0 {
    return -1
  }
  let mut out = 0
  for i = 0; i < v.length(); i = i + 1 {
    let c = v[i].to_int()
    if c < 0x30 || c > 0x39 {
      return -1
    }
    out = out * 10 + (c - 0x30)
    if out < 0 {
      return -1
    }
  }
  out
}

///|
/// Whether the connection survives this message (RFC 9112 §9.3).
///
/// HTTP/1.1 keeps it open unless told otherwise; HTTP/1.0 closes it unless told
/// otherwise. Getting this backwards is how a server hangs.
fn alive(fields : Array[@header.Header], version : String) -> Bool {
  let eleven = version == "HTTP/1.1"
  match find(fields, "connection") {
    Some(v) => {
      let c = text(v[:]).to_lower()
      if c.contains("close") {
        false
      } else if c.contains("keep-alive") {
        true
      } else {
        eleven
      }
    }
    None => eleven
  }
}

///|
/// Whether a field holds `want` among its comma-separated values.
fn token(fields : Array[@header.Header], name : String, want : String) -> Bool {
  match find(fields, name) {
    Some(v) => text(v[:]).to_lower().contains(want)
    None => false
  }
}

// -- octets -------------------------------------------------------------------

///|
/// The offset of the blank line that ends a head, or `-1`.
///
/// Both `\r\n\r\n` and the bare `\n\n` a hand-written client sends are accepted;
/// §2.2 says a recipient may.
fn blank_line(data : BytesView) -> Int32 {
  for i = 0; i < data.length(); i = i + 1 {
    if data[i] == b'\n' {
      if i + 1 < data.length() && data[i + 1] == b'\n' {
        return i + 1
      }
      if i + 2 < data.length() && data[i + 1] == b'\r' && data[i + 2] == b'\n' {
        return i + 1
      }
    }
  }
  -1
}

///|
/// Where the line starting at `from` ends, not counting its terminator, or `-1`.
fn line_end(data : BytesView, from : Int32) -> Int32 {
  for i = from; i < data.length(); i = i + 1 {
    if data[i] == b'\n' {
      return if i > from && data[i - 1] == b'\r' { i - 1 } else { i }
    }
  }
  -1
}

///|
/// The offset just past the terminator of the line ending at `at`.
fn past(data : BytesView, at : Int32) -> Int32 {
  let mut i = at
  if i < data.length() && data[i] == b'\r' {
    i = i + 1
  }
  if i < data.length() && data[i] == b'\n' {
    i = i + 1
  }
  i
}

///|
/// The offset of the space at or after `from`, or `-1`.
fn space(data : BytesView, from : Int32) -> Int32 {
  for i = from; i < data.length(); i = i + 1 {
    if data[i] == b' ' {
      return i
    }
  }
  -1
}

///|
/// Octets as the text they spell, one code unit per octet.
fn text(v : BytesView) -> String {
  let out = StringBuilder()
  for i = 0; i < v.length(); i = i + 1 {
    out.write_char(v[i].to_int().unsafe_to_char())
  }
  out.to_string()
}

///|
/// Whether an octet may appear in a token — a verb, or a field name (RFC 9110
/// §5.6.2).
fn is_token(c : Int32) -> Bool {
  (c >= 0x30 && c <= 0x39) ||
  (c >= 0x41 && c <= 0x5a) ||
  (c >= 0x61 && c <= 0x7a) ||
  c == 0x21 ||
  (c >= 0x23 && c <= 0x27) ||
  c == 0x2a ||
  c == 0x2b ||
  c == 0x2d ||
  c == 0x2e ||
  c == 0x5e ||
  c == 0x5f ||
  c == 0x60 ||
  c == 0x7c ||
  c == 0x7e
}
