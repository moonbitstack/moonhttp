// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Transport mode backing a WebTransport session.
#derive(Eq, Debug)
pub(all) enum Transport {
  /// Native HTTP/3 WebTransport using QUIC datagrams and associated streams.
  Http3
  /// HTTP/2 Extended CONNECT fallback carrying all datagrams inside Capsules.
  Http2Capsule
}

///|
pub extend Transport with Eq::{equal, not_equal}

///|
pub extend Transport with Debug::{to_repr}

///|
/// Lifecycle state of a WebTransport session.
#derive(Eq, Debug)
pub(all) enum SessionState {
  Open
  Draining
  Closed(code~ : UInt32, reason~ : String)
}

///|
pub extend SessionState with Eq::{equal, not_equal}

///|
pub extend SessionState with Debug::{to_repr}

///|
/// Pure Sans-I/O WebTransport session state machine shared across HTTP/3 and
/// HTTP/2 Capsule fallback modes.
pub struct WebTransportSession {
  session_id : UInt64
  transport : Transport
  mut state : SessionState
  mut max_data : UInt64
  mut max_streams_bidi : UInt64
  mut max_streams_uni : UInt64
  inbox : Array[Byte]
  datagrams : Array[Bytes]
  streams : Map[UInt64, Bool]
}

///|
pub fn WebTransportSession::new(
  session_id : UInt64,
  transport~ : Transport = Http3,
  max_data~ : UInt64 = 1048576UL,
  max_streams_bidi~ : UInt64 = 64UL,
  max_streams_uni~ : UInt64 = 64UL,
) -> WebTransportSession {
  {
    session_id,
    transport,
    state: Open,
    max_data,
    max_streams_bidi,
    max_streams_uni,
    inbox: [],
    datagrams: [],
    streams: Map([]),
  }
}

///|
pub fn WebTransportSession::state(self : WebTransportSession) -> SessionState {
  self.state
}

///|
/// Register an associated bidirectional or unidirectional WebTransport stream.
pub fn WebTransportSession::accept_stream(
  self : WebTransportSession,
  stream_id : UInt64,
  bidi~ : Bool = true,
) -> Unit raise Refused {
  match self.state {
    Closed(code~, reason~) => raise Closed(code~, reason~)
    _ => self.streams[stream_id] = bidi
  }
}

///|
pub fn WebTransportSession::stream_count(self : WebTransportSession) -> Int32 {
  self.streams.length()
}

///|
/// Queue an outgoing datagram formatted for this session's transport mode.
pub fn WebTransportSession::encode_datagram(
  self : WebTransportSession,
  payload : BytesView,
) -> Bytes raise Refused {
  match self.state {
    Closed(code~, reason~) => raise Closed(code~, reason~)
    _ =>
      match self.transport {
        Http3 => encode_datagram(self.session_id, payload)
        Http2Capsule => Capsule::Datagram(payload.to_owned()).encode()
      }
  }
}

///|
/// Feed raw Capsule stream bytes into the session, returning all decoded capsules.
pub fn WebTransportSession::feed_capsules(
  self : WebTransportSession,
  data : BytesView,
) -> Array[Capsule] raise Refused {
  for i in 0..<data.length() {
    self.inbox.push(data[i])
  }
  let out : Array[Capsule] = []
  while true {
    let view = Bytes::from_array(self.inbox[:])[:]
    match decode_capsule(view) {
      None => break
      Some((cap, used)) => {
        let rest : Array[Byte] = []
        for i in used..<self.inbox.length() {
          rest.push(self.inbox[i])
        }
        self.inbox.clear()
        for b in rest {
          self.inbox.push(b)
        }
        self.apply(cap)
        out.push(cap)
      }
    }
  }
  out
}

///|
/// Feed an HTTP/3 QUIC datagram belonging to a session; ignores mismatched IDs.
pub fn WebTransportSession::feed_datagram(
  self : WebTransportSession,
  data : BytesView,
) -> Bytes? raise Refused {
  let (sid, payload) = decode_datagram(data)
  if sid != self.session_id {
    return None
  }
  self.datagrams.push(payload)
  Some(payload)
}

///|
pub fn WebTransportSession::take_datagrams(
  self : WebTransportSession,
) -> Array[Bytes] {
  let out : Array[Bytes] = []
  for d in self.datagrams {
    out.push(d)
  }
  self.datagrams.clear()
  out
}

///|
pub fn WebTransportSession::close(
  self : WebTransportSession,
  code~ : UInt32 = 0U,
  reason~ : String = "",
) -> Bytes {
  self.state = Closed(code~, reason~)
  Capsule::CloseSession(code~, reason~).encode()
}

///|
fn WebTransportSession::apply(
  self : WebTransportSession,
  cap : Capsule,
) -> Unit {
  match cap {
    Datagram(data) => self.datagrams.push(data)
    DrainSession => if self.state is Open { self.state = Draining }
    CloseSession(code~, reason~) => self.state = Closed(code~, reason~)
    WtMaxData(limit) => if limit > self.max_data { self.max_data = limit }
    WtMaxStreams(bidi~, limit~) =>
      if bidi {
        if limit > self.max_streams_bidi {
          self.max_streams_bidi = limit
        }
      } else if limit > self.max_streams_uni {
        self.max_streams_uni = limit
      }
    WtStreamDataBlocked(_) | Unknown(..) => ()
  }
}
