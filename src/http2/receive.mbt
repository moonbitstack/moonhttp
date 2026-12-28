// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Read and handle one frame, or the client preface; `false` when the held octets
/// do not hold a whole one yet.
fn Conn::frame(self : Conn) -> Bool raise Refused {
  let data = self.held[self.at:]
  if self.role is Server && !self.preface {
    let n = if data.length() < preface.length() {
      data.length()
    } else {
      preface.length()
    }
    for i = 0; i < n; i = i + 1 {
      if data[i] != preface[i] {
        raise self.fail(
          error_protocol_error, "not an HTTP/2 connection preface",
        )
      }
    }
    if n < preface.length() {
      return false
    }
    self.at = self.at + n
    self.preface = true
    return true
  }
  let head = FrameHeader::decode(self.held, offset=self.at) catch {
    _ => return false
  }
  if head.length > self.mine.max_frame_size {
    raise self.fail(
      error_frame_size_error, "a frame longer than SETTINGS_MAX_FRAME_SIZE",
    )
  }
  if data.length() < 9 + head.length {
    return false
  }
  let (frame, used) = decode(self.held, offset=self.at) catch {
    FrameSizeError(m) => raise self.fail(error_frame_size_error, m)
    e => raise self.fail(error_protocol_error, e.to_string())
  }
  self.at = self.at + used
  self.handle(head, frame)
  true
}

///|
fn Conn::handle(
  self : Conn,
  head : FrameHeader,
  frame : Frame,
) -> Unit raise Refused {
  // A field block in progress admits nothing but its own CONTINUATION (§6.10).
  if self.block is Some(b) {
    guard frame is Continuation(stream_id~, fragment~, end_headers~) &&
      stream_id == b.stream else {
      raise self.fail(error_protocol_error, "a frame inside a field block")
    }
    b.buf.write_bytesview(fragment)
    self.bound(b.buf)
    if end_headers {
      self.block = None
      self.complete(b)
    }
    return
  }
  if !self.greeted {
    guard frame is Settings(ack=false, ..) else {
      raise self.fail(
        error_protocol_error, "a first frame that is not SETTINGS",
      )
    }
    self.greeted = true
  }
  let zero = head.stream_id == 0
  match frame {
    Settings(..) | Ping(..) | GoAway(..) if !zero =>
      raise self.fail(error_protocol_error, "a connection frame on a stream")
    Data(..)
    | Headers(..)
    | Priority(..)
    | RstStream(..)
    | PushPromise(..)
    | Continuation(..) if zero =>
      raise self.fail(error_protocol_error, "a stream frame on stream 0")
    Data(stream_id~, data~, end_stream~, ..) =>
      self.data_in(stream_id, data, end_stream, head.length)
    Headers(stream_id~, fragment~, end_stream~, end_headers~, priority~, ..) => {
      let b = {
        stream: stream_id,
        promised: None,
        end: end_stream,
        buf: Buffer(),
        looped: priority is Some(p) && p.stream_dependency == stream_id,
      }
      self.open(b, fragment, end_headers)
    }
    PushPromise(stream_id~, promised_id~, fragment~, end_headers~, ..) => {
      if self.role is Server {
        raise self.fail(error_protocol_error, "a PUSH_PROMISE from a client")
      }
      if !self.strict().enable_push {
        raise self.fail(error_protocol_error, "a PUSH_PROMISE with push off")
      }
      let b = {
        stream: stream_id,
        promised: Some(promised_id),
        end: false,
        buf: Buffer(),
        looped: false,
      }
      self.open(b, fragment, end_headers)
    }
    Priority(stream_id~, priority~) =>
      // Priority signals are advisory and RFC 9113 deprecates them; only a stream
      // made to depend on itself is an error (§5.3.1).
      if priority.stream_dependency == stream_id {
        self.refuse(stream_id, error_protocol_error)
      }
    RstStream(stream_id~, error_code~) =>
      if self.streams.contains(stream_id) {
        self.events.push(Reset(stream=stream_id, code=error_code, remote=true))
        self.close(stream_id, ResetThere)
      } else if self.idle(stream_id) {
        raise self.fail(error_protocol_error, "RST_STREAM on an idle stream")
      }
    Settings(params~, ack~) =>
      if ack {
        self.acked()
      } else {
        self.settle(params)
      }
    Ping(payload~, ack~) =>
      if ack {
        self.events.push(PingAcked(payload))
      } else {
        self.write(Frame::Ping(payload~, ack=true))
        self.events.push(Ping(payload))
      }
    GoAway(last_stream_id~, error_code~, debug~) => {
      self.gone = Some(last_stream_id)
      self.events.push(GoAway(code=error_code, last=last_stream_id, debug~))
    }
    WindowUpdate(stream_id~, increment~) => self.widened(stream_id, increment)
    Continuation(..) =>
      raise self.fail(
        error_protocol_error, "a CONTINUATION outside a field block",
      )
    Unknown(..) => ()
  }
}

///|
/// Start a field block, and finish it at once when it fits in one frame.
fn Conn::open(
  self : Conn,
  b : Block,
  fragment : Bytes,
  end_headers : Bool,
) -> Unit raise Refused {
  b.buf.write_bytesview(fragment)
  self.bound(b.buf)
  if end_headers {
    self.complete(b)
  } else {
    self.block = Some(b)
  }
}

///|
/// A field block can never be larger than the list it decodes to, give or take a
/// few octets per field, so one past SETTINGS_MAX_HEADER_LIST_SIZE is a peer
/// sending CONTINUATION frames without end.
fn Conn::bound(self : Conn, buf : Buffer) -> Unit raise Refused {
  if self.strict().max_header_list_size is Some(n) && buf.length() > n {
    raise self.fail(
      error_enhance_your_calm, "a field block past SETTINGS_MAX_HEADER_LIST_SIZE",
    )
  }
}

///|
/// A whole field block: decoded at once, whatever becomes of it, because the two
/// ends' HPACK tables must stay in step.
fn Conn::complete(self : Conn, b : Block) -> Unit raise Refused {
  let fields = Some(
    self.dec.decode(
      b.buf.to_bytes()[:],
      limit?=self.strict().max_header_list_size,
    ),
  ) catch {
    @hpack.Exceeded(..) => None
    e => raise self.fail(error_compression_error, e.to_string())
  }
  match b.promised {
    Some(promised) => self.promise_in(b.stream, promised, fields)
    None => self.headers_in(b, fields)
  }
}

///|
fn Conn::headers_in(
  self : Conn,
  b : Block,
  fields : Array[@header.Header]?,
) -> Unit raise Refused {
  let id = b.stream
  guard self.streams.get(id) is Some(s) else {
    return self.headers_new(b, fields)
  }
  if s.phase is (HalfRemote | ReservedLocal) {
    return self.refuse(id, error_stream_closed)
  }
  guard fields is Some(fields) else {
    return self.refuse(id, error_enhance_your_calm)
  }
  if b.looped {
    return self.refuse(id, error_protocol_error)
  }
  if s.phase is ReservedRemote {
    s.phase = HalfLocal
  }
  if s.got {
    // A second head after the final one is the trailers, which end the stream.
    if !b.end || fault(fields, Trailers) is Some(_) {
      return self.refuse(id, error_protocol_error)
    }
    self.events.push(Trailers(stream=id, fields~))
    return self.ended(s)
  }
  // Only a client waits for a head on a stream it already has: the response.
  if fault(fields, Response) is Some(_) {
    return self.refuse(id, error_protocol_error)
  }
  let code = status(fields)
  if code < 200 {
    // HTTP/2 has no 101 (§8.6), and a 1xx never ends a stream.
    if code == 101 || b.end {
      return self.refuse(id, error_protocol_error)
    }
    self.events.push(Informational(stream=id, fields~))
    return
  }
  s.got = true
  s.length = if s.head || code == 204 || code == 304 {
    None
  } else {
    length(fields)
  }
  self.events.push(Response(stream=id, fields~))
  if b.end {
    self.ended(s)
  }
}
