// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Join ranges that overlap or touch, in ascending order (RFC 9110 §14.2).
///
/// Touching counts: `0-99` and `100-199` are one run of two hundred octets, and
/// sending them as two parts costs a boundary for nothing.
fn coalesce(parts : Array[Part]) -> Array[Part] {
  let sorted = parts.copy()
  sorted.sort()
  let out : Array[Part] = []
  for part in sorted {
    if out.length() > 0 && part.at <= out[out.length() - 1].last + 1L {
      let last = out[out.length() - 1]
      if part.last > last.last {
        out[out.length() - 1] = { at: last.at, last: part.last, }
      }
    } else {
      out.push(part)
    }
  }
  out
}

// ------------------------------------------------------------------ answering

///|
/// A `Content-Range` field value (RFC 9110 §14.4): where a part sits in the
/// whole, or — in a 416 — only how big the whole is.
///
/// `part` is absent in the `*/complete` form a 416 carries. `complete` is
/// absent in the `part/*` form, which says the total length was not known when
/// the field was written.
#derive(Eq, Debug)
pub(all) struct Content {
  unit : String
  part : Part?
  complete : Int64?
}

///|
pub extend Content with Eq::{equal, not_equal}

///|
pub extend Content with Debug::{to_repr}

///|
/// The `Content-Range` of a part that was served (RFC 9110 §14.4).
///
/// `complete` is the length of the whole representation. Leaving it out writes
/// `*`, which §14.4 reserves for a sender that does not know the total — a
/// generated response being streamed, say. Give it when it is known: a client
/// recombining parts needs it.
pub fn Content::new(
  part : Part,
  complete? : Int64,
  unit~ : String = unit,
) -> Content {
  { unit, part: Some(part), complete, }
}

///|
/// The `Content-Range` a 416 carries: `bytes */1234` (RFC 9110 §14.4).
///
/// It names no part because there is none to name; the number is what the
/// client needs in order to ask again for something that exists.
pub fn unsatisfied(complete : Int64, unit~ : String = unit) -> Content {
  { unit, part: None, complete: Some(complete), }
}

///|
/// Write a `Content-Range` field value (RFC 9110 §14.4).
pub fn Content::encode(self : Content) -> String {
  let out = StringBuilder()
  out.write_string(self.unit)
  out.write_char(' ')
  match self.part {
    Some(part) => {
      out.write_string(part.at.to_string())
      out.write_char('-')
      out.write_string(part.last.to_string())
    }
    None => out.write_char('*')
  }
  out.write_char('/')
  match self.complete {
    Some(complete) => out.write_string(complete.to_string())
    None => out.write_char('*')
  }
  out.to_string()
}

///|
/// Read a `Content-Range` field value (RFC 9110 §14.4).
///
/// `None` is a value that cannot be trusted, and §14.4 is explicit about what
/// follows: a recipient must not recombine content with a stored representation
/// on the strength of an invalid `Content-Range`. So a last position before the
/// first, or a complete length that does not reach past the last position, is
/// refused here rather than repaired.
pub fn Content::decode(value : StringView) -> Content raise Refused {
  let value = trim(value)
  let mut space = -1
  for i = 0; i < value.length(); i = i + 1 {
    if value[i] == ' ' {
      space = i
      break
    }
  }
  if space <= 0 {
    raise Refused("Content-Range missing unit separator")
  }
  let unit = value[0:space].to_owned()
  let rest = trim(value[space + 1:])
  let mut slash = -1
  for i = 0; i < rest.length(); i = i + 1 {
    if rest[i] == '/' {
      slash = i
      break
    }
  }
  if slash < 0 {
    raise Refused("Content-Range missing '/'")
  }
  let range = rest[0:slash]
  let whole = rest[slash + 1:]
  let complete = if whole.to_owned() == "*" {
    None
  } else {
    guard digits(whole) is Some(complete) else {
      raise Refused("invalid Content-Range complete length")
    }
    Some(complete)
  }
  if range.to_owned() == "*" {
    // §14.4: the unsatisfied form has to say how long the whole is, or it
    // carries no information at all.
    guard complete is Some(_) else {
      raise Refused("unsatisfied Content-Range missing complete length")
    }
    return { unit, part: None, complete, }
  }
  let mut dash = -1
  for i = 0; i < range.length(); i = i + 1 {
    if range[i] == '-' {
      dash = i
      break
    }
  }
  if dash < 0 {
    raise Refused("Content-Range missing '-'")
  }
  guard digits(range[0:dash]) is Some(at) else {
    raise Refused("invalid Content-Range first position")
  }
  guard digits(range[dash + 1:]) is Some(last) else {
    raise Refused("invalid Content-Range last position")
  }
  if last < at {
    raise Refused("Content-Range last position before first")
  }
  if complete is Some(complete) && complete <= last {
    raise Refused("Content-Range complete length does not pass last position")
  }
  { unit, part: Some({ at, last, }), complete, }
}

///|
/// The `Accept-Ranges` field value (RFC 9110 §14.3).
///
/// `none` is not the absence of the field: it says outright that range requests
/// will not be honoured, which stops a client from trying and failing.
pub fn accept(ranges~ : Bool = true, unit~ : String = unit) -> String {
  if ranges {
    unit
  } else {
    "none"
  }
}

// ----------------------------------------------------------------- multipart

///|
/// The `Content-Type` a multi-range 206 carries (RFC 9110 §14.6).
pub fn multipart(boundary : StringView) -> String {
  "multipart/byteranges; boundary=" + boundary.to_owned()
}

///|
/// The body of a multi-range 206 (RFC 9110 §14.6): one part per range, each
/// with its own `Content-Type` and `Content-Range`, then a closing boundary.
///
/// `parts` pairs each range with its octets — this package does no reading, so
/// the caller fetches them. `kind` is the representation's own media type,
/// which §14.6 repeats in every part because each part is a document in its
/// own right.
pub fn parts(
  parts : ArrayView[(Part, Bytes)],
  boundary~ : String,
  kind~ : String,
  complete? : Int64,
  unit~ : String = unit,
) -> Bytes {
  let out = Buffer()
  for one in parts {
    out.write_bytesview(b"\r\n--")
    out.write_bytesview(ascii(boundary))
    out.write_bytesview(b"\r\nContent-Type: ")
    out.write_bytesview(ascii(kind))
    out.write_bytesview(b"\r\nContent-Range: ")
    out.write_bytesview(ascii(Content::new(one.0, complete?, unit~).encode()))
    out.write_bytesview(b"\r\n\r\n")
    out.write_bytesview(one.1)
  }
  out.write_bytesview(b"\r\n--")
  out.write_bytesview(ascii(boundary))
  out.write_bytesview(b"--\r\n")
  out.to_bytes()
}

///|
/// A boundary, a media type and a `Content-Range` are all ASCII by grammar
/// (RFC 9110 §14.6, §8.3), so this is a cast and not an encoding.
fn ascii(text : StringView) -> Bytes {
  let out : Array[Byte] = []
  for ch in text {
    out.push((ch.to_int() & 0xff).to_byte())
  }
  Bytes::from_array(out)
}
