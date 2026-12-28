// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The request at the front of `data`, and how many octets it took.
///
/// Raises [`Refused::Partial`] while the head has not all arrived, which is the
/// answer a caller reads more on. This reads the head only: the body is framed by
/// [`Request::body`] and is the caller's to collect, because a body may be larger
/// than anything worth holding in one buffer.
///
/// One empty line before the request is skipped, as RFC 9112 §2.2 asks: old clients send one after a
/// body. The refusals a server owes are made here, so nobody reading requests has to remember them:
/// an HTTP/1.1 request with no `Host`, any with two (§3.2), a version this cannot speak (RFC 9110
/// §15.6.6), and a `Transfer-Encoding` on HTTP/1.0 (§6.1).
pub fn request(
  whole : BytesView,
  limits~ : Limits = limits,
) -> (Request, Int32) raise Refused {
  let skip = if whole.length() >= 2 && whole[0] == b'\r' && whole[1] == b'\n' {
    2
  } else if whole.length() >= 1 && whole[0] == b'\n' {
    1
  } else {
    0
  }
  let data = whole[skip:]
  let (line, fields, used) = head(data, limits)
  let (verb, target, version) = request_line(line)
  if version[:6] != "HTTP/1" {
    raise Version("a version this does not speak")
  }
  let hosts = fields.iter().filter(f => f.name == ascii("host")).count()
  if hosts > 1 {
    raise Malformed("more than one Host field")
  }
  if hosts == 0 && version != "HTTP/1.0" {
    raise Malformed("an HTTP/1.1 request with no Host field")
  }
  if version == "HTTP/1.0" && find(fields, "transfer-encoding") is Some(_) {
    raise Smuggled("a Transfer-Encoding on HTTP/1.0")
  }
  let body = framing(fields, true)
  (
    {
      verb,
      target,
      version,
      fields,
      body,
      expects: token(fields, "expect", "100-continue"),
      keep_alive: alive(fields, version),
    },
    skip + used,
  )
}

///|
/// The response at the front of `data`, and how many octets it took.
///
/// `verb` is the one the request used, because it decides the framing: a
/// response to HEAD has no body however its fields read (RFC 9112 §6.3).
pub fn response(
  data : BytesView,
  verb~ : String = "GET",
  limits~ : Limits = limits,
) -> (Response, Int32) raise Refused {
  let (line, fields, used) = head(data, limits)
  let (version, status, reason) = status_line(line)
  let body = if verb.to_upper() == "HEAD" ||
    status == 204 ||
    status == 304 ||
    (status >= 100 && status < 200) {
    Empty
  } else {
    match framing(fields, false) {
      // A response with neither a length nor a chunked coding runs to the close of
      // the connection, which a request may never do.
      Empty =>
        if find(fields, "content-length") is Some(_) {
          Empty
        } else {
          Closed
        }
      other => other
    }
  }
  (
    {
      version,
      status,
      reason,
      fields,
      body,
      keep_alive: alive(fields, version),
    },
    used,
  )
}

///|
/// The head: a first line and the fields under it, terminated by a blank line.
fn head(
  data : BytesView,
  limits : Limits,
) -> (BytesView, Array[@header.Header], Int32) raise Refused {
  let end = blank_line(data)
  if end < 0 {
    // Not all here yet — unless it is already past what will ever be read.
    if data.length() > limits.head {
      raise Exceeded(limit=limits.head, got=data.length())
    }
    raise Partial
  }
  if end > limits.head {
    raise Exceeded(limit=limits.head, got=end)
  }
  let mut at = line_end(data, 0)
  if at < 0 {
    raise Partial
  }
  let line = data[0:at]
  let fields : Array[@header.Header] = []
  let mut pos = past(data, at)
  while pos < end {
    let stop = line_end(data, pos)
    if stop < 0 || stop > end {
      raise Partial
    }
    if stop == pos {
      break
    }
    if fields.length() >= limits.fields {
      raise Exceeded(limit=limits.fields, got=fields.length() + 1)
    }
    fields.push(field(data[pos:stop]))
    pos = past(data, stop)
  }
  at = end
  (line, fields, past(data, end))
}

///|
/// One field line, `name: value` with the name lowercased and the value trimmed of
/// optional whitespace (RFC 9112 §5).
///
/// Obsolete line folding is refused rather than unfolded: §5.2 says a recipient
/// must either reject the message or replace the fold with spaces before
/// forwarding, and rejecting is the side that cannot be used to smuggle anything.
fn field(line : BytesView) -> @header.Header raise Refused {
  if line.length() > 0 && (line[0] == b' ' || line[0] == b'\t') {
    raise Smuggled("an obsolete folded field line")
  }
  let mut colon = -1
  for i = 0; i < line.length(); i = i + 1 {
    if line[i] == b':' {
      colon = i
      break
    }
  }
  if colon <= 0 {
    raise Malformed("a field line with no name")
  }
  // No space is allowed between the name and the colon (§5.1), and allowing one is
  // a known request-smuggling vector.
  if line[colon - 1] == b' ' || line[colon - 1] == b'\t' {
    raise Smuggled("whitespace before the colon of a field line")
  }
  let name = Buffer()
  for i = 0; i < colon; i = i + 1 {
    let c = line[i].to_int()
    if !is_token(c) {
      raise Malformed("a field name with a character it may not have")
    }
    name.write_byte((if c >= 0x41 && c <= 0x5a { c + 32 } else { c }).to_byte())
  }
  let mut from = colon + 1
  let mut to = line.length()
  while from < to && (line[from] == b' ' || line[from] == b'\t') {
    from = from + 1
  }
  while to > from && (line[to - 1] == b' ' || line[to - 1] == b'\t') {
    to = to - 1
  }
  // RFC 9110 §5.5: a value is visible characters, space and tab. NUL, a bare CR and the rest change
  // meaning from one parser to the next.
  for i = from; i < to; i = i + 1 {
    let c = line[i].to_int()
    if (c < 0x20 && c != 0x09) || c == 0x7f {
      raise Malformed("a field value with a control character")
    }
  }
  { name: name.to_bytes(), value: line[from:to].to_owned(), }
}

///|
/// `METHOD SP target SP HTTP/x.y` (RFC 9112 §3).
fn request_line(line : BytesView) -> (String, String, String) raise Refused {
  let first = space(line, 0)
  if first < 0 {
    raise Malformed("a request line with no target")
  }
  let second = space(line, first + 1)
  if second < 0 {
    raise Malformed("a request line with no version")
  }
  let verb = text(line[0:first])
  for i = 0; i < first; i = i + 1 {
    if !is_token(line[i].to_int()) {
      raise Malformed("a verb with a character it may not have")
    }
  }
  if first + 1 == second {
    raise Malformed("an empty request target")
  }
  (verb, text(line[first + 1:second]), version(line[second + 1:]))
}

///|
/// `HTTP/x.y SP status SP reason` (RFC 9112 §4).
fn status_line(line : BytesView) -> (String, Int32, String) raise Refused {
  let first = space(line, 0)
  if first < 0 {
    raise Malformed("a status line with no code")
  }
  let v = version(line[0:first])
  let rest = line[first + 1:]
  if rest.length() < 3 {
    raise Malformed("a status code is three digits")
  }
  let mut status = 0
  for i = 0; i < 3; i = i + 1 {
    let c = rest[i].to_int()
    if c < 0x30 || c > 0x39 {
      raise Malformed("a status code is three digits")
    }
    status = status * 10 + (c - 0x30)
  }
  // The reason phrase may be empty, and §4 says a client must not act on it.
  let reason = if rest.length() > 4 { text(rest[4:]) } else { "" }
  (v, status, reason)
}

///|
/// `HTTP/x.y`, checked rather than taken on trust.
fn version(v : BytesView) -> String raise Refused {
  if v.length() != 8 ||
    v[0] != b'H' ||
    v[1] != b'T' ||
    v[2] != b'T' ||
    v[3] != b'P' ||
    v[4] != b'/' ||
    v[6] != b'.' {
    raise Malformed("not an HTTP version")
  }
  let major = v[5].to_int()
  let minor = v[7].to_int()
  if major < 0x30 || major > 0x39 || minor < 0x30 || minor > 0x39 {
    raise Malformed("not an HTTP version")
  }
  text(v)
}
