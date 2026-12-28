// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Sign an HTTP message per RFC 9421 using a caller-supplied `@spec.Signer`,
/// returning `(signature_input_header, signature_header)`.
pub fn sign_message(
  label : String,
  msg : Message,
  params : SigParams,
  signer : &@spec.Signer,
) -> (String, String) raise Refused {
  let base = signature_base(msg, params)
  let raw = signer.sign(utf8_bytes(base)[:])
  let sig_input = label + "=" + params.serialize()
  let sig_dict = @sfv.SfvDict::new()
  sig_dict.set(
    label,
    @sfv.Member::Item(@sfv.SfvItem::of(@sfv.BareItem::Bytes(raw))),
  )
  (sig_input, @sfv.serialize_dict(sig_dict))
}

///|
/// Verify an RFC 9421 signature using a caller-supplied `@spec.Verifier`.
pub fn verify_message(
  label : String,
  msg : Message,
  params : SigParams,
  signature_header : StringView,
  verifier : &@spec.Verifier,
  now? : @moondate.Moment,
) -> Bool raise Refused {
  match (params.expires, now) {
    (Some(exp), Some(current)) =>
      match (exp.epoch(), current.epoch()) {
        (Some(e), Some(c)) => if c > e { raise Expired }
        _ => ()
      }
    _ => ()
  }
  let sig_dict = @sfv.parse_dict(signature_header) catch {
    _ => raise Malformed("invalid Signature header")
  }
  let sig_bytes = match sig_dict[label] {
    Some(@sfv.Item({ value: @sfv.Bytes(b), .. })) => b
    _ => raise Malformed("missing signature bytes for label " + label)
  }
  let base = signature_base(msg, params)
  verifier.verify(utf8_bytes(base)[:], sig_bytes[:])
}

///|
/// Compute an RFC 9421 HMAC signature using a caller-supplied `@spec.Mac`.
pub fn mac_message(
  label : String,
  msg : Message,
  params : SigParams,
  mac : &@spec.Mac,
) -> (String, String) raise Refused {
  let base = signature_base(msg, params)
  mac.write(utf8_bytes(base)[:])
  let raw = mac.finish()
  let sig_input = label + "=" + params.serialize()
  let sig_dict = @sfv.SfvDict::new()
  sig_dict.set(
    label,
    @sfv.Member::Item(@sfv.SfvItem::of(@sfv.BareItem::Bytes(raw))),
  )
  (sig_input, @sfv.serialize_dict(sig_dict))
}

///|
fn utf8_bytes(text : String) -> Bytes {
  let out : Array[Byte] = []
  for ch in text {
    let cp = ch.to_int()
    if cp < 0x80 {
      out.push(cp.to_byte())
    } else if cp < 0x800 {
      out.push((0xc0 | (cp >> 6)).to_byte())
      out.push((0x80 | (cp & 0x3f)).to_byte())
    } else if cp < 0x10000 {
      out.push((0xe0 | (cp >> 12)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3f)).to_byte())
      out.push((0x80 | (cp & 0x3f)).to_byte())
    } else {
      out.push((0xf0 | (cp >> 18)).to_byte())
      out.push((0x80 | ((cp >> 12) & 0x3f)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3f)).to_byte())
      out.push((0x80 | (cp & 0x3f)).to_byte())
    }
  }
  Bytes::from_array(out)
}
