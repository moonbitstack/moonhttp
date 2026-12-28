// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Errors raised by RFC 9530 Digest Fields or RFC 9421 HTTP Message Signatures.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  MissingComponent(String)
  UnknownAlgorithm(String)
  Mismatch
  Expired
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Malformed(_)
    | MissingComponent(_)
    | UnknownAlgorithm(_)
    | Mismatch
    | Expired => @moonward.ErrorClass::Refused
  }
}

///|
/// Compute an RFC 9530 `Content-Digest` / `Repr-Digest` dictionary header value
/// for a single algorithm token (e.g. `"sha-256"`, `"sha-512"`).
pub fn encode_digest(
  alg : String,
  hash : &@spec.Hash,
  body : BytesView,
) -> String {
  let sum = @spec.digest(hash, body)
  let dict = @sfv.SfvDict::new()
  dict.set(
    lower(alg),
    @sfv.Member::Item(@sfv.SfvItem::of(@sfv.BareItem::Bytes(sum))),
  )
  @sfv.serialize_dict(dict)
}

///|
/// Parse an RFC 9530 `Content-Digest` / `Repr-Digest` header into `(alg, bytes)` entries.
pub fn parse_digest(value : StringView) -> Array[(String, Bytes)] raise Refused {
  let dict = @sfv.parse_dict(value) catch {
    _ => raise Malformed("invalid structured dictionary in Digest header")
  }
  let out : Array[(String, Bytes)] = []
  for pair in dict.entries {
    match pair.1 {
      @sfv.Item({ value: @sfv.Bytes(b), .. }) => out.push((pair.0, b))
      _ => raise Malformed("digest member must be a byte sequence")
    }
  }
  out
}

///|
/// Verify an RFC 9530 digest header against `body` using a caller-supplied hash
/// implementation in constant time (`@spec.ct_eq`).
pub fn verify_digest(
  header : StringView,
  alg : String,
  hash : &@spec.Hash,
  body : BytesView,
) -> Bool raise Refused {
  let entries = parse_digest(header)
  let want = lower(alg)
  for pair in entries {
    if pair.0 == want {
      let actual = @spec.digest(hash, body)
      return @spec.ct_eq(pair.1[:], actual[:]).to_bool()
    }
  }
  false
}

///|
/// Parse an RFC 9530 `Want-Content-Digest` / `Want-Repr-Digest` preference header.
pub fn parse_want_digest(
  value : StringView,
) -> Array[(String, Int64)] raise Refused {
  let dict = @sfv.parse_dict(value) catch {
    _ => raise Malformed("invalid Want-Digest header")
  }
  let out : Array[(String, Int64)] = []
  for pair in dict.entries {
    match pair.1 {
      @sfv.Item({ value: @sfv.Int(n), .. }) => out.push((pair.0, n))
      _ => raise Malformed("Want-Digest preference must be an integer 0..10")
    }
  }
  out
}

///|
fn lower(text : String) -> String {
  let out = StringBuilder()
  for ch in text {
    let n = ch.to_int()
    out.write_char(
      if n >= 0x41 && n <= 0x5a {
        (n + 32).unsafe_to_char()
      } else {
        ch
      },
    )
  }
  out.to_string()
}
