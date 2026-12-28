// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Which end of a connection a [`Conn`] is.
#derive(Eq, Debug)
pub(all) enum Role {
  Server
  Client
}

///|
pub extend Role with Eq::{not_equal, equal}

///|
pub extend Role with Debug::{to_repr}

///|
/// What a connection reads from its peer.
///
/// As in `http1`, a message is a head, any number of `Data`, then `End`; trailers
/// come as `Trailers` before the `End`. `Reset` with `remote=false` is a stream this
/// side refused, with the RST_STREAM already queued. `Settings` and `Ping` have
/// already been acknowledged when they are read.
#derive(Eq, Debug)
pub(all) enum Event {
  Request(stream~ : Int32, fields~ : Array[@header.Header])
  Response(stream~ : Int32, fields~ : Array[@header.Header])
  // A 1xx response, of which a stream may have several before its final one.
  Informational(stream~ : Int32, fields~ : Array[@header.Header])
  Trailers(stream~ : Int32, fields~ : Array[@header.Header])
  Data(stream~ : Int32, data~ : Bytes)
  End(stream~ : Int32)
  Reset(stream~ : Int32, code~ : Int32, remote~ : Bool)
  // The server promised `promised`, a response to the request in `fields`, on
  // the client's stream `stream`.
  Pushed(stream~ : Int32, promised~ : Int32, fields~ : Array[@header.Header])
  // Stream 0 is the connection.
  WindowUpdated(stream~ : Int32, delta~ : Int32)
  // The peer's settings, now in force.
  Settings(Settings)
  // This side's settings, now that the peer has acknowledged them.
  SettingsAcked(Settings)
  Ping(Bytes)
  PingAcked(Bytes)
  GoAway(code~ : Int32, last~ : Int32, debug~ : Bytes)
  NeedData
  // The peer closed the transport.
  Closed
}

///|
pub extend Event with Eq::{not_equal, equal}

///|
pub extend Event with Debug::{to_repr}

///|
/// Where a stream that is not idle or closed stands (RFC 9113 §5.1).
priv enum Phase {
  ReservedLocal
  ReservedRemote
  Open
  // This side has sent END_STREAM.
  HalfLocal
  // The peer has.
  HalfRemote
}

///|
priv struct Stream {
  id : Int32
  mut phase : Phase
  // How much this side may still send.
  mut send : Int32
  recv : Window
  // This side's final head has gone out, so a further HEADERS is trailers.
  mut sent : Bool
  // The peer's has arrived.
  mut got : Bool
  // The peer's declared content-length, checked against what arrives (§8.1.1).
  mut length : Int32?
  mut received : Int32
  // The request was HEAD, so the response has no body whatever it declares.
  mut head : Bool
}

///|
/// A field block waiting for its CONTINUATION frames (§6.10).
priv struct Block {
  stream : Int32
  // The stream a PUSH_PROMISE promises, `None` for HEADERS.
  promised : Int32?
  end : Bool
  buf : Buffer
  // The HEADERS frame made the stream depend on itself (§5.3.1).
  looped : Bool
}

///|
/// How many closed streams a connection remembers, to tell a frame that crossed
/// this side's RST_STREAM in flight, which §5.4.2 says to ignore, from one sent on
/// a stream long finished.
let remembered : Int32 = 256

///|
/// How a closed stream ended, which is what a late frame on it means (RFC 9113 §5.1).
priv enum Ending {
  /// This side reset it, and the peer may not have heard yet: late frames are ignored (§5.4.2).
  ResetHere
  /// The peer reset it: a late frame is a stream error.
  ResetThere
  /// The peer sent END_STREAM on it: a late frame is a connection error.
  EndedThere
}

///|
/// An HTTP/2 connection without a socket (RFC 9113): octets in, events out; calls
/// in, octets out.
///
/// The caller owns the I/O. It hands what it reads to [`Conn::receive`], takes
/// events from [`Conn::next`] until `NeedData`, and writes whatever [`Conn::take`]
/// returns, which may be frames the connection queued on its own: the opening
/// SETTINGS, acknowledgements, window updates, resets. The design is python-hyper
/// h2's (https://python-hyper.org/projects/h2/): stream states, flow control,
/// settings, header compression and field validation are kept here once, so a
/// server, a client and a test over recorded octets all run the same code.
struct Conn {
  role : Role
  // Settings in force: acknowledged by the peer.
  mut mine : Settings
  // Settings sent and not yet acknowledged, oldest first.
  pending : Array[Settings]
  mut theirs : Settings
  enc : @hpack.Encoder
  dec : @hpack.Decoder
  // A table size the encoder owes the peer at the start of its next block (RFC
  // 7541 §4.2).
  mut resize : Int32?
  streams : Map[Int32, Stream]
  // Recently closed streams and how each ended.
  closed : Map[Int32, Ending]
  order : Array[Int32]
  // The highest id dropped from `closed`: below it, a stream may have run without a record of it.
  mut forgotten : Int32
  mut held : Bytes
  mut at : Int32
  mut eof : Bool
  out : Buffer
  events : Array[Event]
  // A server has read the client's preface.
  mut preface : Bool
  // The peer's first SETTINGS has arrived.
  mut greeted : Bool
  recv : Window
  mut send : Int32
  // The next stream id this side may open or promise.
  mut next_id : Int32
  // The highest stream id the peer has opened or promised.
  mut last_peer : Int32
  mut block : Block?
  // The last stream id this side's GOAWAY said it would process.
  mut told : Int32?
  // The last stream id the peer's GOAWAY said it would process.
  mut gone : Int32?
  mut dead : Bool
}

///|
/// A connection at its start, with its opening frames queued: the client's
/// preface and SETTINGS, or the server's SETTINGS (§3.4).
///
/// `settings` take effect when the peer acknowledges them; until then both ends go
/// by [`initial`]. Settings outside what §6.5.2 allows abort, since no peer could
/// accept them.
pub fn Conn::new(role : Role, settings~ : Settings = settings) -> Conn {
  if settings.fault() is Some(why) {
    abort("http2.Conn::new: \{why}")
  }
  let conn = {
    role,
    mine: initial,
    pending: [settings],
    theirs: initial,
    enc: @hpack.Encoder::new(),
    dec: @hpack.Decoder::new(),
    resize: None,
    streams: Map([]),
    closed: Map([]),
    order: [],
    held: b"",
    at: 0,
    eof: false,
    out: Buffer(),
    events: [],
    preface: false,
    greeted: false,
    recv: Window::new(initial.initial_window_size),
    send: initial.initial_window_size,
    next_id: if role is Client {
      1
    } else {
      2
    },
    last_peer: 0,
    forgotten: 0,
    block: None,
    told: None,
    gone: None,
    dead: false,
  }
  if role is Client {
    conn.out.write_bytesview(preface)
  }
  conn.write(Frame::Settings(params=settings.pairs(initial, role), ack=false))
  conn
}

///|
/// Octets read from the peer. Empty means the peer closed the transport.
pub fn Conn::receive(self : Conn, data : BytesView) -> Unit raise Refused {
  if data.length() == 0 {
    self.eof = true
    return
  }
  if self.eof {
    raise Order("octets received after the peer closed")
  }
  let buf = Buffer(capacity=self.held.length() - self.at + data.length())
  buf.write_bytesview(self.held[self.at:])
  buf.write_bytesview(data)
  self.held = buf.to_bytes()
  self.at = 0
}
