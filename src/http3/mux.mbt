// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Events emitted by the multi-stream HTTP/3 incremental event machine (`Mux`).
#derive(Eq, Debug)
pub(all) enum MuxEvent {
  StreamOpened(UInt64)
  Headers(stream_id~ : UInt64, payload~ : Bytes)
  Data(stream_id~ : UInt64, payload~ : Bytes)
  Finished(UInt64)
  DatagramEnabled
  ClosedCriticalStream(UInt64)
}

///|
pub extend MuxEvent with Eq::{equal, not_equal}

///|
pub extend MuxEvent with Debug::{to_repr}

///|
/// Symmetric multi-stream HTTP/3 incremental event machine with
/// `SETTINGS_H3_DATAGRAM` (RFC 9297 `0x33`) negotiation.
pub struct Mux {
  is_client : Bool
  mut next_stream_id : UInt64
  mut datagram_enabled : Bool
  streams : Map[UInt64, Array[Byte]]
  events : Array[MuxEvent]
  writes : Array[(UInt64, Bytes)]
}

///|
pub fn Mux::new(is_client~ : Bool = true) -> Mux {
  {
    is_client,
    next_stream_id: if is_client {
      0UL
    } else {
      1UL
    },
    datagram_enabled: false,
    streams: Map([]),
    events: [],
    writes: [],
  }
}

///|
/// Allocate and open the next bidirectional HTTP/3 request stream ID.
pub fn Mux::open_request_stream(self : Mux) -> UInt64 {
  let id = self.next_stream_id
  self.next_stream_id += 4UL
  self.streams[id] = []
  self.events.push(StreamOpened(id))
  id
}

///|
/// Enable RFC 9297 `SETTINGS_H3_DATAGRAM` (`0x33 = 1`) on this connection.
pub fn Mux::enable_datagram(self : Mux) -> Unit {
  if !self.datagram_enabled {
    self.datagram_enabled = true
    self.events.push(DatagramEnabled)
  }
}

///|
pub fn Mux::datagram_enabled(self : Mux) -> Bool {
  self.datagram_enabled
}

///|
/// Queue outgoing encoded bytes for a specific QUIC stream ID.
pub fn Mux::queue_write(
  self : Mux,
  stream_id : UInt64,
  data : BytesView,
) -> Unit {
  self.writes.push((stream_id, data.to_owned()))
}

///|
/// Drain all pending outgoing `(stream_id, bytes)` writes.
pub fn Mux::take_stream_writes(self : Mux) -> Array[(UInt64, Bytes)] {
  let out : Array[(UInt64, Bytes)] = []
  for item in self.writes {
    out.push(item)
  }
  self.writes.clear()
  out
}

///|
/// Feed incoming HTTP/3 frame bytes for `stream_id`.
///
/// Decodes complete RFC 9114 TLV frames incrementally and ignores GREASE/unknown frames.
pub fn Mux::feed_stream(
  self : Mux,
  stream_id : UInt64,
  data : BytesView,
  fin~ : Bool = false,
) -> Unit {
  let buf = match self.streams.get(stream_id) {
    Some(existing) => existing
    None => {
      let fresh : Array[Byte] = []
      self.streams[stream_id] = fresh
      self.events.push(StreamOpened(stream_id))
      fresh
    }
  }
  for i in 0..<data.length() {
    buf.push(data[i])
  }
  while buf.length() > 0 {
    let view = Bytes::from_array(buf[:])[:]
    match decode_tlv(view) {
      None => break
      Some((kind, payload, used)) => {
        let rest : Array[Byte] = []
        for i in used..<buf.length() {
          rest.push(buf[i])
        }
        buf.clear()
        for b in rest {
          buf.push(b)
        }
        if kind == 0x00UL {
          self.events.push(Data(stream_id~, payload~))
        } else if kind == 0x01UL {
          self.events.push(Headers(stream_id~, payload~))
        } else if kind == 0x04UL {
          // SETTINGS frame: inspect for SETTINGS_H3_DATAGRAM (0x33 = 1).
          if has_h3_datagram_setting(payload[:]) {
            self.enable_datagram()
          }
        }
        // Unknown / GREASE frame types are ignored per RFC 9114 §7.2.8.
      }
    }
  }
  if fin {
    self.events.push(Finished(stream_id))
    self.streams.remove(stream_id)
  }
}

///|
/// Pop the next queued `MuxEvent`, or `None` when drained.
pub fn Mux::poll_event(self : Mux) -> MuxEvent? {
  if self.events.length() == 0 {
    None
  } else {
    Some(self.events.remove(0))
  }
}

///|
fn decode_varint_local(data : BytesView) -> (UInt64, Int32)? {
  if data.length() == 0 {
    return None
  }
  let first = data[0].to_int()
  let prefix = first >> 6
  let width = 1 << prefix
  if data.length() < width {
    return None
  }
  let mut val = (first & 0x3f).to_uint64()
  for i in 1..<width {
    val = (val << 8) | data[i].to_int().to_uint64()
  }
  Some((val, width))
}

///|
fn decode_tlv(data : BytesView) -> (UInt64, Bytes, Int32)? {
  let (kind, used_k) = match decode_varint_local(data) {
    Some(p) => p
    None => return None
  }
  let (len64, used_l) = match decode_varint_local(data[used_k:]) {
    Some(p) => p
    None => return None
  }
  let head = used_k + used_l
  let len = len64.to_int()
  if len < 0 || head + len > data.length() {
    return None
  }
  Some((kind, data[head:head + len].to_owned(), head + len))
}

///|
fn has_h3_datagram_setting(payload : BytesView) -> Bool {
  let mut pos = 0
  while pos < payload.length() {
    let (id, uk) = match decode_varint_local(payload[pos:]) {
      Some(p) => p
      None => return false
    }
    pos += uk
    let (val, uv) = match decode_varint_local(payload[pos:]) {
      Some(p) => p
      None => return false
    }
    pos += uv
    if id == 0x33UL && val == 1UL {
      return true
    }
  }
  false
}
