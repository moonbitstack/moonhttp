// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The next event from the peer.
///
/// A connection error raises `Connection` with the GOAWAY already queued in
/// [`Conn::take`], after which the connection is finished. A stream error does not
/// raise: the RST_STREAM is queued and the stream ends with `Reset`.
pub fn Conn::next(self : Conn) -> Event raise Refused {
  if self.events.length() > 0 {
    return self.events.remove(0)
  }
  if self.dead {
    raise Order("the connection already failed")
  }
  while self.frame() {
    if self.events.length() > 0 {
      return self.events.remove(0)
    }
  }
  if self.eof {
    Closed
  } else {
    NeedData
  }
}

///|
/// The octets queued for the peer since the last call.
pub fn Conn::take(self : Conn) -> Bytes {
  let out = self.out.to_bytes()
  self.out.reset()
  out
}

///|
/// This side's settings in force.
pub fn Conn::settings(self : Conn) -> Settings {
  self.mine
}

///|
/// The peer's settings in force.
pub fn Conn::peer_settings(self : Conn) -> Settings {
  self.theirs
}

///|
/// The id the next stream this side opens, or the next push it promises, will
/// have.
pub fn Conn::next_stream(self : Conn) -> Int32 {
  self.next_id
}

///|
/// How much this side may send on `stream` now, the smaller of its own window and
/// the connection's; stream 0 is the connection alone.
pub fn Conn::window(self : Conn, stream : Int32) -> Int32 {
  let n = if stream == 0 {
    self.send
  } else {
    match self.streams.get(stream) {
      Some(s) => if s.send < self.send { s.send } else { self.send }
      None => 0
    }
  }
  if n < 0 {
    0
  } else {
    n
  }
}

// -- bookkeeping --------------------------------------------------------------

///|
fn Conn::write(self : Conn, frame : Frame) -> Unit {
  self.out.write_bytesview(frame.encode())
}

///|
/// Whether `id` is one the peer opens: odd from a client, even from a server.
fn Conn::peers(self : Conn, id : Int32) -> Bool {
  (id % 2 == 1) == (self.role is Server)
}

///|
/// Whether neither end has used `id` yet.
fn Conn::idle(self : Conn, id : Int32) -> Bool {
  if self.peers(id) {
    id > self.last_peer
  } else {
    id >= self.next_id
  }
}

///|
/// How many streams one side has open, counting toward the other's
/// SETTINGS_MAX_CONCURRENT_STREAMS (§5.1.2); reserved streams do not count.
fn Conn::active(self : Conn, peer : Bool) -> Int32 {
  let mut n = 0
  for id, s in self.streams {
    if self.peers(id) == peer && !(s.phase is (ReservedLocal | ReservedRemote)) {
      n = n + 1
    }
  }
  n
}

///|
/// The settings this side is moving to: the last one sent, acknowledged or not.
///
/// Limits that protect this side (header list size, concurrent streams) are held
/// to these at once rather than after the acknowledgement, which leaves a peer free
/// to retry a refused stream.
fn Conn::strict(self : Conn) -> Settings {
  match self.pending.last() {
    Some(s) => s
    None => self.mine
  }
}

///|
/// A stream that has just started, with windows from both ends' settings in force.
fn Conn::stream(self : Conn, id : Int32, phase : Phase) -> Stream {
  let s = {
    id,
    phase,
    send: self.theirs.initial_window_size,
    recv: Window::new(self.mine.initial_window_size),
    sent: false,
    got: false,
    length: None,
    received: 0,
    head: false,
  }
  self.streams[id] = s
  s
}

///|
fn Conn::close(self : Conn, id : Int32, how : Ending) -> Unit {
  self.streams.remove(id)
  self.closed[id] = how
  self.order.push(id)
  if self.order.length() > remembered {
    let old = self.order.remove(0)
    self.closed.remove(old)
    if old > self.forgotten {
      self.forgotten = old
    }
  }
}

///|
/// A stream error (§5.4.2): RST_STREAM queued, and `Reset` for a stream the caller
/// has heard of.
fn Conn::refuse(self : Conn, id : Int32, code : Int32) -> Unit {
  self.write(Frame::RstStream(stream_id=id, error_code=code))
  if self.streams.contains(id) {
    self.events.push(Reset(stream=id, code~, remote=false))
  }
  self.close(id, ResetHere)
}

///|
/// A connection error (§5.4.1): GOAWAY queued with `msg` as its debug data, and
/// the error to raise.
fn Conn::fail(self : Conn, code : Int32, msg : String) -> Refused {
  self.write(
    Frame::GoAway(
      last_stream_id=self.last(),
      error_code=code,
      debug=octets(msg),
    ),
  )
  self.dead = true
  Connection(code~, msg)
}

///|
/// The last peer stream a GOAWAY may name: never more than an earlier one named
/// (§6.8).
fn Conn::last(self : Conn) -> Int32 {
  match self.told {
    Some(t) if t < self.last_peer => t
    _ => self.last_peer
  }
}

///|
/// Hand `n` octets back to the connection window, with the WINDOW_UPDATE that is
/// due.
fn Conn::credit(self : Conn, n : Int32) -> Unit {
  let inc = self.recv.process(n)
  if inc > 0 {
    self.write(Frame::WindowUpdate(stream_id=0, increment=inc))
  }
}

///|
/// The same for a stream, while the peer may still send on it.
fn Conn::credit_stream(self : Conn, s : Stream, n : Int32) -> Unit {
  if s.phase is (Open | HalfLocal) {
    let inc = s.recv.process(n)
    if inc > 0 {
      self.write(Frame::WindowUpdate(stream_id=s.id, increment=inc))
    }
  }
}

///|
/// Text as octets, one per code unit.
fn octets(s : String) -> Bytes {
  let buf = Buffer()
  for i = 0; i < s.length(); i = i + 1 {
    buf.write_byte((s[i].to_int() & 0xff).to_byte())
  }
  buf.to_bytes()
}
