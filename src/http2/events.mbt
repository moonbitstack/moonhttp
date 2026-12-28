// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// HEADERS on a stream this connection does not have open.
fn Conn::headers_new(
  self : Conn,
  b : Block,
  fields : Array[@header.Header]?,
) -> Unit raise Refused {
  let id = b.stream
  if !self.peers(id) || self.role is Client {
    if self.idle(id) {
      raise self.fail(error_protocol_error, "HEADERS on a stream never opened")
    }
    return self.lapsed(id)
  }
  if !self.idle(id) {
    // An id passed over can never be opened (§5.1.1). Below `forgotten` the stream may really have
    // run, with its trailers still in flight, so only ids still on record are judged.
    if id > self.forgotten && !self.closed.contains(id) {
      raise self.fail(
        error_protocol_error, "a stream id lower than one already used",
      )
    }
    return self.lapsed(id)
  }
  self.last_peer = id
  // After a GOAWAY, streams past the last one it named are not processed (§6.8), and whatever else
  // the peer sends on them before it hears is as good as sent on a stream reset here.
  if self.told is Some(last) && id > last {
    return self.close(id, ResetHere)
  }
  guard fields is Some(fields) else {
    return self.refuse(id, error_enhance_your_calm)
  }
  if self.strict().max_concurrent_streams is Some(n) && self.active(true) >= n {
    return self.refuse(id, error_refused_stream)
  }
  let extended = self.strict().enable_connect_protocol
  if b.looped || fault(fields, Request, extended~) is Some(_) {
    return self.refuse(id, error_protocol_error)
  }
  let s = self.stream(id, Open)
  s.got = true
  s.length = length(fields)
  self.events.push(Request(stream=id, fields~))
  if b.end {
    self.ended(s)
  }
}

///|
/// A frame that only HEADERS or DATA bring, on a stream that has closed. What it means depends on
/// how the stream ended (§5.1).
fn Conn::lapsed(self : Conn, id : Int32) -> Unit raise Refused {
  match self.closed.get(id) {
    Some(ResetHere) => ()
    Some(EndedThere) =>
      raise self.fail(
        error_stream_closed, "a frame after the peer's END_STREAM",
      )
    Some(ResetThere) | None =>
      self.write(Frame::RstStream(stream_id=id, error_code=error_stream_closed))
  }
}

///|
fn Conn::promise_in(
  self : Conn,
  id : Int32,
  promised : Int32,
  fields : Array[@header.Header]?,
) -> Unit raise Refused {
  if promised % 2 != 0 || promised <= self.last_peer {
    raise self.fail(error_protocol_error, "a promised stream id out of order")
  }
  self.last_peer = promised
  match self.streams.get(id) {
    Some(s) if s.phase is (Open | HalfLocal) && !self.peers(id) => ()
    // The associated stream was reset here and the promise crossed the reset.
    _ if self.closed.get(id) is Some(ResetHere) => {
      self.write(Frame::RstStream(stream_id=promised, error_code=error_cancel))
      return self.close(promised, ResetHere)
    }
    _ =>
      raise self.fail(
        error_protocol_error, "a PUSH_PROMISE on a stream that cannot carry one",
      )
  }
  guard fields is Some(fields) && fault(fields, Promise) is None else {
    self.write(
      Frame::RstStream(stream_id=promised, error_code=error_protocol_error),
    )
    return self.close(promised, ResetHere)
  }
  let s = self.stream(promised, ReservedRemote)
  s.head = find(fields, ":method") is Some(m) && m == b"HEAD"
  self.events.push(Pushed(stream=id, promised~, fields~))
}

///|
fn Conn::data_in(
  self : Conn,
  id : Int32,
  data : Bytes,
  end : Bool,
  size : Int32,
) -> Unit raise Refused {
  if !self.recv.consume(size) {
    raise self.fail(error_flow_control_error, "DATA past the connection window")
  }
  guard self.streams.get(id) is Some(s) else {
    // Nobody will read it, so the connection gets it back now.
    self.credit(size)
    if self.idle(id) {
      raise self.fail(error_protocol_error, "DATA on an idle stream")
    }
    return self.lapsed(id)
  }
  match s.phase {
    Open | HalfLocal => ()
    HalfRemote => {
      self.credit(size)
      return self.refuse(id, error_stream_closed)
    }
    ReservedLocal | ReservedRemote =>
      raise self.fail(error_protocol_error, "DATA on a reserved stream")
  }
  if !s.recv.consume(size) {
    self.credit(size)
    return self.refuse(id, error_flow_control_error)
  }
  if !s.got {
    self.credit(size)
    return self.refuse(id, error_protocol_error)
  }
  s.received = s.received + data.length()
  if s.length is Some(n) && s.received > n {
    self.credit(size)
    return self.refuse(id, error_protocol_error)
  }
  // Padding carries nothing for the caller to pace, so it goes back at once.
  let pad = size - data.length()
  if pad > 0 {
    self.credit(pad)
    self.credit_stream(s, pad)
  }
  if data.length() > 0 {
    self.events.push(Data(stream=id, data~))
  }
  if end {
    self.ended(s)
  }
}

///|
/// The peer ended the stream: its content-length is checked, and the stream moves
/// on.
fn Conn::ended(self : Conn, s : Stream) -> Unit {
  if s.length is Some(n) && n != s.received {
    return self.refuse(s.id, error_protocol_error)
  }
  self.events.push(End(stream=s.id))
  match s.phase {
    Open => s.phase = HalfRemote
    HalfLocal => self.close(s.id, EndedThere)
    _ => ()
  }
}

///|
/// The peer's SETTINGS: applied, acknowledged, and reported.
fn Conn::settle(
  self : Conn,
  params : Array[(Int32, Int32)],
) -> Unit raise Refused {
  let before = self.theirs
  let after = match before.merge(params, self.role) {
    Ok(s) => s
    Err((code, why)) => raise self.fail(code, why)
  }
  let delta = after.initial_window_size - before.initial_window_size
  for _, s in self.streams {
    if delta > 0 && s.send > 0x7FFFFFFF - delta {
      raise self.fail(
        error_flow_control_error, "a stream window past 2^31 - 1 after SETTINGS",
      )
    }
    s.send = s.send + delta
  }
  if after.header_table_size != before.header_table_size {
    self.enc.table.resize(after.header_table_size)
    self.resize = Some(after.header_table_size)
  }
  self.theirs = after
  self.write(Frame::Settings(params=[], ack=true))
  self.events.push(Settings(after))
}

///|
/// The peer acknowledged this side's oldest pending SETTINGS, which take effect
/// now.
fn Conn::acked(self : Conn) -> Unit {
  guard self.pending.length() > 0 else { return }
  let before = self.mine
  let after = self.pending.remove(0)
  self.mine = after
  self.dec.limit = after.header_table_size
  let delta = after.initial_window_size - before.initial_window_size
  if delta != 0 {
    for _, s in self.streams {
      s.recv.now = s.recv.now + delta
      s.recv.max = after.initial_window_size
    }
  }
  self.events.push(SettingsAcked(after))
}

///|
fn Conn::widened(self : Conn, id : Int32, inc : Int32) -> Unit raise Refused {
  if id == 0 {
    if inc == 0 {
      raise self.fail(error_protocol_error, "a WINDOW_UPDATE of zero")
    }
    if self.send > 0x7FFFFFFF - inc {
      raise self.fail(
        error_flow_control_error, "the connection window past 2^31 - 1",
      )
    }
    self.send = self.send + inc
    return self.events.push(WindowUpdated(stream=0, delta=inc))
  }
  match self.streams.get(id) {
    Some(s) =>
      if inc == 0 {
        self.refuse(id, error_protocol_error)
      } else if s.send > 0x7FFFFFFF - inc {
        self.refuse(id, error_flow_control_error)
      } else {
        s.send = s.send + inc
        self.events.push(WindowUpdated(stream=id, delta=inc))
      }
    None =>
      if self.idle(id) {
        raise self.fail(error_protocol_error, "WINDOW_UPDATE on an idle stream")
      }
  }
}
