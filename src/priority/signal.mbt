// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Errors raised while parsing RFC 9218 priorities or `PRIORITY_UPDATE` frames.
#derive(Eq, Debug)
pub(all) suberror Refused {
  InvalidUrgency(Int32)
  Malformed(String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    InvalidUrgency(_) | Malformed(_) => @moonward.ErrorClass::Refused
  }
}

///|
/// RFC 9218 extensible priority parameters (`u=0..7`, `i=?0/?1`).
#derive(Eq, Debug)
pub(all) struct ExtPriority {
  urgency : Int32
  incremental : Bool
}

///|
pub extend ExtPriority with Eq::{equal, not_equal}

///|
pub extend ExtPriority with Debug::{to_repr}

///|
/// RFC 9218 §4 default priority: urgency `3`, non-incremental.
pub let default_priority : ExtPriority = { urgency: 3, incremental: false, }

///|
pub fn ExtPriority::new(
  urgency~ : Int32 = 3,
  incremental~ : Bool = false,
) -> ExtPriority raise Refused {
  if urgency < 0 || urgency > 7 {
    raise InvalidUrgency(urgency)
  }
  { urgency, incremental, }
}

///|
/// Parse an RFC 9218 `Priority` Structured Field Dictionary value.
pub fn ExtPriority::parse(value : StringView) -> ExtPriority raise Refused {
  let dict = @sfv.parse_dict(value) catch {
    _ => raise Malformed("invalid structured dictionary in Priority")
  }
  let mut urgency = 3
  let mut incremental = false
  match dict["u"] {
    Some(@sfv.Item({ value: @sfv.Int(n), .. })) => {
      if n < 0L || n > 7L {
        raise InvalidUrgency(n.to_int())
      }
      urgency = n.to_int()
    }
    Some(_) => raise Malformed("Priority u parameter must be an integer 0..7")
    None => ()
  }
  match dict["i"] {
    Some(@sfv.Item({ value: @sfv.Bool(b), .. })) => incremental = b
    Some(_) => raise Malformed("Priority i parameter must be a boolean")
    None => ()
  }
  { urgency, incremental, }
}

///|
/// Serialize as canonical RFC 9218 `Priority` header text.
pub fn ExtPriority::encode(self : ExtPriority) -> String {
  let dict = @sfv.SfvDict::new()
  if self.urgency != 3 {
    dict.set(
      "u",
      @sfv.Member::Item(
        @sfv.SfvItem::of(@sfv.BareItem::Int(self.urgency.to_int64())),
      ),
    )
  }
  if self.incremental {
    dict.set(
      "i",
      @sfv.Member::Item(@sfv.SfvItem::of(@sfv.BareItem::Bool(true))),
    )
  }
  @sfv.serialize_dict(dict)
}

///|
/// HTTP/2 `PRIORITY_UPDATE` frame type code (RFC 9218 §7.1).
pub let h2_frame_type : Int32 = 0x10

///|
/// HTTP/3 `PRIORITY_UPDATE` frame type codes (RFC 9218 §7.2).
pub let h3_request_frame_type : UInt64 = 0xf0700UL

///|
pub let h3_push_frame_type : UInt64 = 0xf0701UL

///|
/// Encode an HTTP/2 `PRIORITY_UPDATE` frame payload (`prioritized_stream_id` + field value).
pub fn encode_h2_update(
  stream_id : Int32,
  priority : ExtPriority,
) -> Bytes raise Refused {
  if stream_id < 0 {
    raise Malformed("negative stream id")
  }
  let out = Buffer()
  out.write_byte(((stream_id >> 24) & 0x7f).to_byte())
  out.write_byte(((stream_id >> 16) & 0xff).to_byte())
  out.write_byte(((stream_id >> 8) & 0xff).to_byte())
  out.write_byte((stream_id & 0xff).to_byte())
  let text = priority.encode()
  for ch in text {
    out.write_byte(ch.to_int().to_byte())
  }
  out.to_bytes()
}

///|
/// Decode an HTTP/2 `PRIORITY_UPDATE` frame payload.
pub fn decode_h2_update(
  payload : BytesView,
) -> (Int32, ExtPriority) raise Refused {
  if payload.length() < 4 {
    raise Malformed("short HTTP/2 PRIORITY_UPDATE payload")
  }
  let id = ((payload[0].to_int() & 0x7f) << 24) |
    (payload[1].to_int() << 16) |
    (payload[2].to_int() << 8) |
    payload[3].to_int()
  let text = ascii_of(payload[4:])
  (id, ExtPriority::parse(text[:]))
}

///|
/// Encode an HTTP/3 `PRIORITY_UPDATE` frame payload (varint stream id + field value).
pub fn encode_h3_update(stream_id : UInt64, priority : ExtPriority) -> Bytes {
  let out = Buffer()
  out.write_bytesview(@varint.encode(stream_id)[:])
  let text = priority.encode()
  for ch in text {
    out.write_byte(ch.to_int().to_byte())
  }
  out.to_bytes()
}

///|
/// Decode an HTTP/3 `PRIORITY_UPDATE` frame payload.
pub fn decode_h3_update(
  payload : BytesView,
) -> (UInt64, ExtPriority) raise Refused {
  let (id, used) = match @varint.decode(payload) {
    Some(pair) => pair
    None => raise Malformed("invalid stream id varint in H3 PRIORITY_UPDATE")
  }
  let text = ascii_of(payload[used:])
  (id, ExtPriority::parse(text[:]))
}

///|
fn ascii_of(bytes : BytesView) -> String {
  let out = StringBuilder()
  for i in 0..<bytes.length() {
    out.write_char(bytes[i].to_int().unsafe_to_char())
  }
  out.to_string()
}
