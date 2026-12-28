// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
