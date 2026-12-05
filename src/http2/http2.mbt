// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// The HTTP/2 connection preface (RFC 9113 §3.5).

///|
/// The HTTP/2 client connection preface (RFC 9113 §3.5): the fixed, case-sensitive
/// 24-octet sequence `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` a client sends before its
/// first frame, which must be a SETTINGS frame. Its bytes deliberately form a
/// malformed HTTP/1.1 request so an HTTP/1.1-only server rejects it cleanly.
pub let preface : Bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

///|
/// Whether `data` begins with the exact 24-octet HTTP/2 connection preface.
pub fn has_preface(data : Bytes) -> Bool {
  let magic = preface
  if data.length() < magic.length() {
    return false
  }
  for i = 0; i < magic.length(); i = i + 1 {
    if data[i] != magic[i] {
      return false
    }
  }
  true
}
// The self-built HTTP/2 frame layer (RFC 9113 §4, §6). Byte-level, pure, and
// exhaustively round-trippable: every frame type encodes to and decodes from the
// exact wire bytes, so the transport can be layered on top without touching the
// codec. No sockets here — that is the multiplexer's job, sequenced after.

///|
/// HTTP/2 frame type codes (RFC 9113 §6).
pub let frame_data : Int32 = 0x0

///|
/// HEADERS: opens a stream and carries its HPACK header block.
pub let frame_headers : Int32 = 0x1

///|
/// PRIORITY: the deprecated stream-dependency hint; accepted and ignored.
pub let frame_priority : Int32 = 0x2

///|
/// RST_STREAM: abort one stream without touching the connection.
pub let frame_rst_stream : Int32 = 0x3

///|
/// SETTINGS: the connection parameters each peer announces, and their ack.
pub let frame_settings : Int32 = 0x4

///|
/// PUSH_PROMISE: server push, which gRPC never uses.
pub let frame_push_promise : Int32 = 0x5

///|
/// PING: the round-trip probe keepalive is built on.
pub let frame_ping : Int32 = 0x6

///|
/// GOAWAY: stop opening streams, and here is the last id I accepted.
pub let frame_goaway : Int32 = 0x7

///|
/// WINDOW_UPDATE: hand the peer more flow-control credit.
pub let frame_window_update : Int32 = 0x8

///|
/// CONTINUATION: the rest of a header block too large for one frame.
pub let frame_continuation : Int32 = 0x9

///|
/// HTTP/2 frame flags (RFC 9113 §6). Flags are type-specific; the same bit
/// carries different meaning per frame type, hence the shared numeric values.
pub let flag_end_stream : Int32 = 0x1

///|
/// `ACK` on SETTINGS and PING shares bit 0x1 with `END_STREAM`.
pub let flag_ack : Int32 = 0x1

///|
/// END_HEADERS: no CONTINUATION follows this header block.
pub let flag_end_headers : Int32 = 0x4

///|
/// PADDED: a length byte and that many padding bytes wrap the payload.
pub let flag_padded : Int32 = 0x8

///|
/// PRIORITY: this HEADERS frame carries a stream-dependency block.
pub let flag_priority : Int32 = 0x20

///|
/// SETTINGS parameter identifiers (RFC 9113 §6.5.2).
pub let settings_header_table_size : Int32 = 0x1

///|
/// SETTINGS_ENABLE_PUSH: whether the peer may send PUSH_PROMISE.
pub let settings_enable_push : Int32 = 0x2

///|
/// SETTINGS_MAX_CONCURRENT_STREAMS: how many streams may be open at once.
pub let settings_max_concurrent_streams : Int32 = 0x3

///|
/// SETTINGS_INITIAL_WINDOW_SIZE: the flow-control credit a new stream starts with.
pub let settings_initial_window_size : Int32 = 0x4

///|
/// SETTINGS_MAX_FRAME_SIZE: the largest payload the peer will accept in one frame.
pub let settings_max_frame_size : Int32 = 0x5

///|
/// SETTINGS_MAX_HEADER_LIST_SIZE: the advisory ceiling on a decoded header list.
pub let settings_max_header_list_size : Int32 = 0x6

///|
/// SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441 §3): the extended CONNECT that carries
/// WebSockets over HTTP/2.
pub let settings_enable_connect_protocol : Int32 = 0x8

///|
/// HTTP/2 error codes (RFC 9113 §7), carried by RST_STREAM and GOAWAY.
pub let error_no_error : Int32 = 0x0

///|
/// PROTOCOL_ERROR: the peer broke the protocol in a way not covered below.
pub let error_protocol_error : Int32 = 0x1

///|
/// INTERNAL_ERROR: the endpoint failed for reasons of its own.
pub let error_internal_error : Int32 = 0x2

///|
/// FLOW_CONTROL_ERROR: the peer sent more than its credit allowed.
pub let error_flow_control_error : Int32 = 0x3

///|
/// SETTINGS_TIMEOUT: a SETTINGS frame went unacknowledged too long.
pub let error_settings_timeout : Int32 = 0x4

///|
/// STREAM_CLOSED: a frame arrived for a stream that was already finished.
pub let error_stream_closed : Int32 = 0x5

///|
/// FRAME_SIZE_ERROR: the frame's length is invalid for its type.
pub let error_frame_size_error : Int32 = 0x6

///|
/// REFUSED_STREAM: the stream was declined before any processing, so it is safe to retry.
pub let error_refused_stream : Int32 = 0x7

///|
/// CANCEL: the stream is no longer wanted.
pub let error_cancel : Int32 = 0x8

///|
/// COMPRESSION_ERROR: the HPACK context is corrupt, which kills the connection.
pub let error_compression_error : Int32 = 0x9

///|
/// CONNECT_ERROR: the TCP connection behind a CONNECT stream failed.
pub let error_connect_error : Int32 = 0xA

///|
/// ENHANCE_YOUR_CALM: the peer is generating too much load.
pub let error_enhance_your_calm : Int32 = 0xB

///|
/// INADEQUATE_SECURITY: the transport does not meet the minimum this endpoint requires.
pub let error_inadequate_security : Int32 = 0xC

///|
/// HTTP_1_1_REQUIRED: the request cannot be served over HTTP/2.
pub let error_http_1_1_required : Int32 = 0xD

///|
/// The stream-priority block shared by PRIORITY frames and the optional priority
/// section of HEADERS (RFC 9113 §5.3.2). `weight` is the raw wire byte (`0..255`);
/// the effective priority weight is `weight + 1` (§6.3).
#derive(Eq)
pub(all) struct Priority {
  exclusive : Bool
  stream_dependency : Int32
  weight : Int32
}

///|
/// Why a frame or a connection was refused.
///
/// `Incomplete` is the normal "need more bytes" signal a streaming reader catches to
/// wait for the rest, and `FrameSizeError` and `ProtocolError` are frames that do not
/// decode. A [`Conn`] raises only the last two kinds: `Connection` when the peer broke
/// the connection, with the GOAWAY that says so already queued, and `Order` when this
/// side sent something the protocol does not allow now.
#derive(Eq)
pub(all) suberror Refused {
  Incomplete
  FrameSizeError(String)
  ProtocolError(String)
  Connection(code~ : Int32, String)
  Order(String)
}

///|
/// Frame errors print as the wire fault they are, so a log line names the frame
/// and the field that was wrong.
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Incomplete => logger.write_string("Incomplete")
    FrameSizeError(m) => logger.write_string("FrameSizeError(" + m + ")")
    ProtocolError(m) => logger.write_string("ProtocolError(" + m + ")")
    Connection(code~, m) =>
      logger.write_string("Connection(code=\{code}, " + m + ")")
    Order(m) => logger.write_string("Order(" + m + ")")
  }
}

///|
/// A decoded HTTP/2 frame (RFC 9113 §6). Each variant carries the semantic
/// payload with padding already stripped; `padding` is the number of padding
/// bytes to (re)emit. `Unknown` preserves extension/unrecognised frames verbatim
/// so a reader can forward or ignore them (RFC 9113 §4.1).
#derive(Eq)
pub(all) enum Frame {
  Data(stream_id~ : Int32, data~ : Bytes, end_stream~ : Bool, padding~ : Int32)
  Headers(
    stream_id~ : Int32,
    fragment~ : Bytes,
    end_stream~ : Bool,
    end_headers~ : Bool,
    priority~ : Priority?,
    padding~ : Int32,
  )
  Priority(stream_id~ : Int32, priority~ : Priority)
  RstStream(stream_id~ : Int32, error_code~ : Int32)
  Settings(params~ : Array[(Int32, Int32)], ack~ : Bool)
  PushPromise(
    stream_id~ : Int32,
    promised_id~ : Int32,
    fragment~ : Bytes,
    end_headers~ : Bool,
    padding~ : Int32,
  )
  Ping(payload~ : Bytes, ack~ : Bool)
  GoAway(last_stream_id~ : Int32, error_code~ : Int32, debug~ : Bytes)
  WindowUpdate(stream_id~ : Int32, increment~ : Int32)
  Continuation(stream_id~ : Int32, fragment~ : Bytes, end_headers~ : Bool)
  Unknown(ftype~ : Int32, flags~ : Int32, stream_id~ : Int32, payload~ : Bytes)
}

// -- big-endian primitives --------------------------------------------------

// The frame header's widths are `moonvar`'s arithmetic. These wrappers stay because a
// frame field is read at an offset the length check has already cleared, so they answer
// a value rather than an `Option` the caller would have to unwrap at eighty sites.

///|
fn be_write_u16(buf : Buffer, n : Int32) -> Unit {
  @fixed.write_u16(buf, n)
}

///|
fn be_write_u24(buf : Buffer, n : Int32) -> Unit {
  @fixed.write_u24(buf, n)
}

///|
fn be_write_u32(buf : Buffer, n : Int32) -> Unit {
  @fixed.write_u32(buf, n.reinterpret_as_uint())
}

///|
fn be_read_u16(data : Bytes, off : Int32) -> Int32 {
  @fixed.read_u16(data[:], at=off).unwrap()
}

///|
fn be_read_u24(data : Bytes, off : Int32) -> Int32 {
  @fixed.read_u24(data[:], at=off).unwrap()
}

///|
fn be_read_u32(data : Bytes, off : Int32) -> Int32 {
  @fixed.read_u32(data[:], at=off).unwrap().reinterpret_as_int()
}

///|
/// Write a 31-bit stream identifier with the reserved top bit optionally set (the
/// `E` exclusive bit in a priority block; always clear elsewhere per §4.1).
fn be_write_stream_id(buf : Buffer, id : Int32, top_bit : Bool) -> Unit {
  let top = if top_bit { 0x8000_0000U } else { 0U }
  @fixed.write_u32(buf, (id.reinterpret_as_uint() & 0x7FFF_FFFFU) | top)
}

///|
fn be_write_priority(buf : Buffer, p : Priority) -> Unit {
  be_write_stream_id(buf, p.stream_dependency, p.exclusive)
  buf.write_byte(p.weight.to_byte())
}

///|
fn parse_priority(payload : Bytes, off : Int32) -> Priority {
  let raw = be_read_u32(payload, off)
  {
    exclusive: (payload[off].to_int() & 0x80) != 0,
    stream_dependency: raw & 0x7FFFFFFF,
    weight: payload[off + 4].to_int(),
  }
}

// -- frame header -----------------------------------------------------------

///|
/// The fixed 9-octet frame header (RFC 9113 §4.1): a 24-bit payload length, an
/// 8-bit type, 8-bit flags, a reserved bit, and a 31-bit stream identifier.
#derive(Eq)
pub(all) struct FrameHeader {
  length : Int32
  ftype : Int32
  flags : Int32
  stream_id : Int32
}

///|
/// Encode a `FrameHeader` to its 9 wire octets.
pub fn FrameHeader::encode(self : FrameHeader) -> Bytes {
  let buf = Buffer()
  be_write_u24(buf, self.length)
  buf.write_byte(self.ftype.to_byte())
  buf.write_byte(self.flags.to_byte())
  be_write_stream_id(buf, self.stream_id, false)
  buf.to_bytes()
}

///|
/// Decode the 9-octet frame header at `offset`. Raises `Incomplete` when fewer
/// than 9 octets are available. The reserved bit is masked off the stream id.
pub fn FrameHeader::decode(
  data : Bytes,
  offset~ : Int32 = 0,
) -> FrameHeader raise Refused {
  if offset + 9 > data.length() {
    raise Incomplete
  }
  {
    length: be_read_u24(data, offset),
    ftype: data[offset + 3].to_int(),
    flags: data[offset + 4].to_int(),
    stream_id: be_read_u32(data, offset + 5) & 0x7FFFFFFF,
  }
}

// -- frame encoding ---------------------------------------------------------

///|
/// The numeric frame-type code of this frame (RFC 9113 §6).
pub fn Frame::code(self : Frame) -> Int32 {
  match self {
    Data(..) => frame_data
    Headers(..) => frame_headers
    Priority(..) => frame_priority
    RstStream(..) => frame_rst_stream
    Settings(..) => frame_settings
    PushPromise(..) => frame_push_promise
    Ping(..) => frame_ping
    GoAway(..) => frame_goaway
    WindowUpdate(..) => frame_window_update
    Continuation(..) => frame_continuation
    Unknown(ftype~, ..) => ftype
  }
}

///|
/// Assemble a full frame from its header fields and an already-built payload.
fn emit(
  ftype : Int32,
  flags : Int32,
  stream_id : Int32,
  payload : Bytes,
) -> Bytes {
  let buf = Buffer()
  be_write_u24(buf, payload.length())
  buf.write_byte(ftype.to_byte())
  buf.write_byte(flags.to_byte())
  be_write_stream_id(buf, stream_id, false)
  buf.write_bytesview(payload)
  buf.to_bytes()
}

///|
/// Write `n` zero padding octets.
fn write_padding(buf : Buffer, n : Int32) -> Unit {
  for i = 0; i < n; i = i + 1 {
    buf.write_byte(b'\x00')
  }
}

///|
/// Encode this frame to its complete wire representation (9-octet header +
/// payload), the exact inverse of `decode_frame`.
pub fn Frame::encode(self : Frame) -> Bytes {
  match self {
    Data(stream_id~, data~, end_stream~, padding~) => {
      let mut flags = 0
      if end_stream {
        flags = flags | flag_end_stream
      }
      let body = Buffer()
      if padding > 0 {
        flags = flags | flag_padded
        body.write_byte(padding.to_byte())
      }
      body.write_bytesview(data)
      write_padding(body, padding)
      emit(frame_data, flags, stream_id, body.to_bytes())
    }
    Headers(
      stream_id~,
      fragment~,
      end_stream~,
      end_headers~,
      priority~,
      padding~,
    ) => {
      let mut flags = 0
      if end_stream {
        flags = flags | flag_end_stream
      }
      if end_headers {
        flags = flags | flag_end_headers
      }
      let body = Buffer()
      if padding > 0 {
        flags = flags | flag_padded
        body.write_byte(padding.to_byte())
      }
      match priority {
        Some(p) => {
          flags = flags | flag_priority
          be_write_priority(body, p)
        }
        None => ()
      }
      body.write_bytesview(fragment)
      write_padding(body, padding)
      emit(frame_headers, flags, stream_id, body.to_bytes())
    }
    Priority(stream_id~, priority~) => {
      let body = Buffer()
      be_write_priority(body, priority)
      emit(frame_priority, 0, stream_id, body.to_bytes())
    }
    RstStream(stream_id~, error_code~) => {
      let body = Buffer()
      be_write_u32(body, error_code)
      emit(frame_rst_stream, 0, stream_id, body.to_bytes())
    }
    Settings(params~, ack~) => {
      let body = Buffer()
      if !ack {
        for pair in params {
          be_write_u16(body, pair.0)
          be_write_u32(body, pair.1)
        }
      }
      emit(frame_settings, if ack { flag_ack } else { 0 }, 0, body.to_bytes())
    }
    PushPromise(stream_id~, promised_id~, fragment~, end_headers~, padding~) => {
      let mut flags = 0
      if end_headers {
        flags = flags | flag_end_headers
      }
      let body = Buffer()
      if padding > 0 {
        flags = flags | flag_padded
        body.write_byte(padding.to_byte())
      }
      be_write_stream_id(body, promised_id, false)
      body.write_bytesview(fragment)
      write_padding(body, padding)
      emit(frame_push_promise, flags, stream_id, body.to_bytes())
    }
    Ping(payload~, ack~) =>
      emit(frame_ping, if ack { flag_ack } else { 0 }, 0, payload)
    GoAway(last_stream_id~, error_code~, debug~) => {
      let body = Buffer()
      be_write_stream_id(body, last_stream_id, false)
      be_write_u32(body, error_code)
      body.write_bytesview(debug)
      emit(frame_goaway, 0, 0, body.to_bytes())
    }
    WindowUpdate(stream_id~, increment~) => {
      let body = Buffer()
      be_write_stream_id(body, increment, false)
      emit(frame_window_update, 0, stream_id, body.to_bytes())
    }
    Continuation(stream_id~, fragment~, end_headers~) =>
      emit(
        frame_continuation,
        if end_headers {
          flag_end_headers
        } else {
          0
        },
        stream_id,
        fragment,
      )
    Unknown(ftype~, flags~, stream_id~, payload~) =>
      emit(ftype, flags, stream_id, payload)
  }
}

// -- frame decoding ---------------------------------------------------------

///|
/// Strip the padding of a PADDED frame body, returning `(content, pad_len)` where
/// `content` excludes the leading pad-length octet and the trailing pad octets.
fn strip_padding(payload : Bytes) -> (Bytes, Int32) raise Refused {
  if payload.length() < 1 {
    raise ProtocolError("padded frame missing pad-length octet")
  }
  let pad_len = payload[0].to_int()
  if 1 + pad_len > payload.length() {
    raise ProtocolError("pad length exceeds payload")
  }
  (payload[1:payload.length() - pad_len].to_owned(), pad_len)
}

///|
/// Decode exactly one frame at `offset`, returning `(frame, bytes_consumed)`
/// where `bytes_consumed` is `9 + payload_length`. Raises `Incomplete` when the
/// buffer does not yet hold the whole frame, or a protocol error when the payload
/// is malformed for its type. The inverse of `Frame::encode`.
pub fn decode(
  data : Bytes,
  offset~ : Int32 = 0,
) -> (Frame, Int32) raise Refused {
  let hdr = FrameHeader::decode(data, offset~)
  let start = offset + 9
  if start + hdr.length > data.length() {
    raise Incomplete
  }
  let payload = data[start:start + hdr.length].to_owned()
  let padded = (hdr.flags & flag_padded) != 0
  let frame = if hdr.ftype == frame_data {
    let (body, pad) = if padded { strip_padding(payload) } else { (payload, 0) }
    Frame::Data(
      stream_id=hdr.stream_id,
      data=body,
      end_stream=(hdr.flags & flag_end_stream) != 0,
      padding=pad,
    )
  } else if hdr.ftype == frame_headers {
    let (region, pad) = if padded {
      strip_padding(payload)
    } else {
      (payload, 0)
    }
    let has_priority = (hdr.flags & flag_priority) != 0
    let priority = if has_priority {
      if region.length() < 5 {
        raise ProtocolError("HEADERS priority block truncated")
      }
      Some(parse_priority(region, 0))
    } else {
      None
    }
    let frag_start = if has_priority { 5 } else { 0 }
    Frame::Headers(
      stream_id=hdr.stream_id,
      fragment=region[frag_start:].to_owned(),
      end_stream=(hdr.flags & flag_end_stream) != 0,
      end_headers=(hdr.flags & flag_end_headers) != 0,
      priority~,
      padding=pad,
    )
  } else if hdr.ftype == frame_priority {
    if payload.length() != 5 {
      raise FrameSizeError("PRIORITY frame must be 5 octets")
    }
    Priority(stream_id=hdr.stream_id, priority=parse_priority(payload, 0))
  } else if hdr.ftype == frame_rst_stream {
    if payload.length() != 4 {
      raise FrameSizeError("RST_STREAM frame must be 4 octets")
    }
    Frame::RstStream(
      stream_id=hdr.stream_id,
      error_code=be_read_u32(payload, 0),
    )
  } else if hdr.ftype == frame_settings {
    let ack = (hdr.flags & flag_ack) != 0
    if ack && payload.length() != 0 {
      raise FrameSizeError("SETTINGS ACK must carry no payload")
    }
    if payload.length() % 6 != 0 {
      raise FrameSizeError("SETTINGS payload must be a multiple of 6 octets")
    }
    let params = []
    for i = 0; i < payload.length(); i = i + 6 {
      params.push((be_read_u16(payload, i), be_read_u32(payload, i + 2)))
    }
    Settings(params~, ack~)
  } else if hdr.ftype == frame_push_promise {
    let (region, pad) = if padded {
      strip_padding(payload)
    } else {
      (payload, 0)
    }
    if region.length() < 4 {
      raise ProtocolError("PUSH_PROMISE missing promised stream id")
    }
    PushPromise(
      stream_id=hdr.stream_id,
      promised_id=be_read_u32(region, 0) & 0x7FFFFFFF,
      fragment=region[4:].to_owned(),
      end_headers=(hdr.flags & flag_end_headers) != 0,
      padding=pad,
    )
  } else if hdr.ftype == frame_ping {
    if payload.length() != 8 {
      raise FrameSizeError("PING frame must be 8 octets")
    }
    Ping(payload~, ack=(hdr.flags & flag_ack) != 0)
  } else if hdr.ftype == frame_goaway {
    if payload.length() < 8 {
      raise FrameSizeError("GOAWAY frame must be at least 8 octets")
    }
    GoAway(
      last_stream_id=be_read_u32(payload, 0) & 0x7FFFFFFF,
      error_code=be_read_u32(payload, 4),
      debug=payload[8:].to_owned(),
    )
  } else if hdr.ftype == frame_window_update {
    if payload.length() != 4 {
      raise FrameSizeError("WINDOW_UPDATE frame must be 4 octets")
    }
    WindowUpdate(
      stream_id=hdr.stream_id,
      increment=be_read_u32(payload, 0) & 0x7FFFFFFF,
    )
  } else if hdr.ftype == frame_continuation {
    Continuation(
      stream_id=hdr.stream_id,
      fragment=payload,
      end_headers=(hdr.flags & flag_end_headers) != 0,
    )
  } else {
    Unknown(ftype=hdr.ftype, flags=hdr.flags, stream_id=hdr.stream_id, payload~)
  }
  (frame, 9 + hdr.length)
}

///|
pub extend Frame with Eq::{not_equal, equal}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
pub extend Refused with Show::{to_string, output}

///|
pub extend FrameHeader with Eq::{not_equal, equal}

///|
pub extend Priority with Eq::{not_equal, equal}
