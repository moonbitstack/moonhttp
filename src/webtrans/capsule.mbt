// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Errors raised while decoding RFC 9297 Capsules or WebTransport session frames.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Truncated
  Malformed(String)
  Closed(code~ : UInt32, reason~ : String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Truncated | Malformed(_) | Closed(..) => @moonward.ErrorClass::Refused
  }
}

///|
/// RFC 9297 and WebTransport Capsule type codes.
pub let cap_datagram : UInt64 = 0x00UL

///|
pub let cap_close_session : UInt64 = 0x2843UL

///|
pub let cap_drain_session : UInt64 = 0x78aeUL

///|
pub let cap_wt_max_data : UInt64 = 0x190b4d3dUL

///|
pub let cap_wt_max_streams_bidi : UInt64 = 0x190b4d3fUL

///|
pub let cap_wt_max_streams_uni : UInt64 = 0x190b4d40UL

///|
pub let cap_wt_stream_data_blocked : UInt64 = 0x190b4d43UL

///|
/// HTTP/3 `SETTINGS_H3_DATAGRAM` identifier (RFC 9297 §2.1.1).
pub let settings_h3_datagram : UInt64 = 0x33UL

///|
/// A typed RFC 9297 Capsule or WebTransport control capsule.
#derive(Eq, Debug)
pub(all) enum Capsule {
  Datagram(Bytes)
  CloseSession(code~ : UInt32, reason~ : String)
  DrainSession
  WtMaxData(UInt64)
  WtMaxStreams(bidi~ : Bool, limit~ : UInt64)
  WtStreamDataBlocked(UInt64)
  Unknown(kind~ : UInt64, payload~ : Bytes)
}

///|
pub extend Capsule with Eq::{equal, not_equal}

///|
pub extend Capsule with Debug::{to_repr}

///|
/// Encode a Quarter-Stream-ID prefixed HTTP/3 Datagram (RFC 9297 §2.1).
pub fn encode_datagram(stream_id : UInt64, payload : BytesView) -> Bytes {
  let out = Buffer()
  out.write_bytesview(@varint.encode(stream_id / 4UL)[:])
  out.write_bytesview(payload)
  out.to_bytes()
}

///|
/// Decode a Quarter-Stream-ID prefixed HTTP/3 Datagram, returning `(stream_id, payload)`.
pub fn decode_datagram(data : BytesView) -> (UInt64, Bytes) raise Refused {
  let (quarter, used) = match @varint.decode(data) {
    Some(pair) => pair
    None => raise Malformed("invalid quarter-stream-id varint")
  }
  (quarter * 4UL, data[used:].to_owned())
}

///|
/// Encode a `Capsule` in RFC 9297 TLV (`type`, `length`, `value`) form.
pub fn Capsule::encode(self : Capsule) -> Bytes {
  let (kind, payload) = match self {
    Datagram(data) => (cap_datagram, data)
    CloseSession(code~, reason~) => {
      let b = Buffer()
      b.write_byte(((code >> 24) & 0xffU).reinterpret_as_int().to_byte())
      b.write_byte(((code >> 16) & 0xffU).reinterpret_as_int().to_byte())
      b.write_byte(((code >> 8) & 0xffU).reinterpret_as_int().to_byte())
      b.write_byte((code & 0xffU).reinterpret_as_int().to_byte())
      for ch in reason {
        b.write_byte(ch.to_int().to_byte())
      }
      (cap_close_session, b.to_bytes())
    }
    DrainSession => (cap_drain_session, b"")
    WtMaxData(limit) => (cap_wt_max_data, @varint.encode(limit))
    WtMaxStreams(bidi~, limit~) =>
      (
        if bidi {
          cap_wt_max_streams_bidi
        } else {
          cap_wt_max_streams_uni
        },
        @varint.encode(limit),
      )
    WtStreamDataBlocked(limit) =>
      (cap_wt_stream_data_blocked, @varint.encode(limit))
    Unknown(kind~, payload~) => (kind, payload)
  }
  let out = Buffer()
  out.write_bytesview(@varint.encode(kind)[:])
  out.write_bytesview(@varint.encode(payload.length().to_uint64())[:])
  out.write_bytesview(payload[:])
  out.to_bytes()
}

///|
/// Decode one `Capsule` from `data`, returning `(capsule, bytes_consumed)` or
/// `None` when more bytes are required.
pub fn decode_capsule(data : BytesView) -> (Capsule, Int32)? raise Refused {
  if data.length() == 0 {
    return None
  }
  let (kind, used_k) = match @varint.decode(data) {
    Some(pair) => pair
    None => return None
  }
  let rest = data[used_k:]
  if rest.length() == 0 {
    return None
  }
  let (len64, used_l) = match @varint.decode(rest) {
    Some(pair) => pair
    None => return None
  }
  let header = used_k + used_l
  let len = len64.to_int()
  if len < 0 || header + len > data.length() {
    return None
  }
  let payload = data[header:header + len]
  let cap = if kind == cap_datagram {
    Capsule::Datagram(payload.to_owned())
  } else if kind == cap_close_session {
    if payload.length() < 4 {
      raise Malformed("short CLOSE_WEBTRANSPORT_SESSION capsule")
    }
    let code = (payload[0].to_int().reinterpret_as_uint() << 24) |
      (payload[1].to_int().reinterpret_as_uint() << 16) |
      (payload[2].to_int().reinterpret_as_uint() << 8) |
      payload[3].to_int().reinterpret_as_uint()
    let reason = StringBuilder()
    for i in 4..<payload.length() {
      reason.write_char(payload[i].to_int().unsafe_to_char())
    }
    Capsule::CloseSession(code~, reason=reason.to_string())
  } else if kind == cap_drain_session {
    Capsule::DrainSession
  } else if kind == cap_wt_max_data {
    let (v, _) = match @varint.decode(payload) {
      Some(pair) => pair
      None => raise Malformed("invalid WT_MAX_DATA varint")
    }
    Capsule::WtMaxData(v)
  } else if kind == cap_wt_max_streams_bidi {
    let (v, _) = match @varint.decode(payload) {
      Some(pair) => pair
      None => raise Malformed("invalid WT_MAX_STREAMS_BIDI varint")
    }
    Capsule::WtMaxStreams(bidi=true, limit=v)
  } else if kind == cap_wt_max_streams_uni {
    let (v, _) = match @varint.decode(payload) {
      Some(pair) => pair
      None => raise Malformed("invalid WT_MAX_STREAMS_UNI varint")
    }
    Capsule::WtMaxStreams(bidi=false, limit=v)
  } else if kind == cap_wt_stream_data_blocked {
    let (v, _) = match @varint.decode(payload) {
      Some(pair) => pair
      None => raise Malformed("invalid WT_STREAM_DATA_BLOCKED varint")
    }
    Capsule::WtStreamDataBlocked(v)
  } else {
    Capsule::Unknown(kind~, payload=payload.to_owned())
  }
  Some((cap, header + len))
}
