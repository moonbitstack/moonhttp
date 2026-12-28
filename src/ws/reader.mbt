// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The frame decoder both of the above wrap, with the extension's claim as a flag so
/// that the rules live in one place.
fn decoded(
  b : BytesView,
  client~ : Bool,
  limit~ : Int32,
  claim : Bool,
) -> (Frame, Int32, Bool)? raise Refused {
  if b.length() < 2 {
    return None
  }
  let b0 = b[0].to_int()
  let b1 = b[1].to_int()
  let mut at = 2
  let mut len = (b1 & 0x7f).to_int64()
  if len == 126L {
    guard @fixed.read_u16(b, at~) is Some(v) else { return None }
    len = v.to_int64()
    at = at + 2
  } else if len == 127L {
    // Read signed, so a length with the top bit set — which §5.2 forbids — comes out
    // negative and `check` refuses it.
    guard @fixed.read_u64(b, at~) is Some(v) else { return None }
    len = v.reinterpret_as_int64()
    at = at + 8
  }
  let (opcode, rsv1) = if claim {
    check_extension(b0, b1, len, client~, limit~)
  } else {
    (check(b0, b1, len, client~, limit~), false)
  }
  // The check bounded it, so narrowing cannot truncate.
  let n = len.to_int()
  let masked = (b1 & 0x80) != 0
  let mut key = 0
  if masked {
    if b.length() < at + 4 {
      return None
    }
    key = at
    at = at + 4
  }
  if b.length() < at + n {
    return None
  }
  let payload : Array[Byte] = []
  if masked {
    // Four octets at a time, because the mask repeats every four and this loop
    // runs once per octet of every frame a client sends.
    let k0 = b[key].to_int()
    let k1 = b[key + 1].to_int()
    let k2 = b[key + 2].to_int()
    let k3 = b[key + 3].to_int()
    payload.reserve_capacity(n)
    let mut i = 0
    while i + 4 <= n {
      payload.push((b[at + i].to_int() ^ k0).to_byte())
      payload.push((b[at + i + 1].to_int() ^ k1).to_byte())
      payload.push((b[at + i + 2].to_int() ^ k2).to_byte())
      payload.push((b[at + i + 3].to_int() ^ k3).to_byte())
      i += 4
    }
    while i < n {
      let k = if (i & 3) == 0 {
        k0
      } else if (i & 3) == 1 {
        k1
      } else if (i & 3) == 2 {
        k2
      } else {
        k3
      }
      payload.push((b[at + i].to_int() ^ k).to_byte())
      i += 1
    }
  } else {
    // A server's frame is not masked, so its payload is a copy and nothing more.
    return Some(
      (
        { fin: (b0 & 0x80) != 0, opcode, payload: b[at:at + n].to_owned(), },
        at + n,
        rsv1,
      ),
    )
  }
  Some(
    (
      { fin: (b0 & 0x80) != 0, opcode, payload: Bytes::from_array(payload), },
      at + n,
      rsv1,
    ),
  )
}

///|
/// A complete application message: text with its payload decoded, binary with its bytes,
/// or a close with its status and reason.
///
/// Control frames do not surface here — a `Reader` answers a ping itself — so an
/// application sees what it sent and received and nothing of the protocol's upkeep.
///
/// Text carries a `String` rather than bytes because §8.1 makes invalid UTF-8 a `1007`
/// failure: bytes that would not decode never get this far, so nothing hands an
/// application a message the peer did not send.
#derive(Eq, Debug)
pub(all) enum Message {
  Text(String)
  Binary(Bytes)
  Close(status~ : Int32, reason~ : Bytes)
}

///|
/// A close frame's payload (RFC 6455 §5.5.1): the status big-endian, then the reason.
pub fn close(status : Int32, reason~ : String = "") -> Bytes {
  let buf = Buffer()
  @fixed.write_u16(buf, status)
  buf.write_bytesview(@utf8.encode(reason))
  buf.to_bytes()
}

///|
/// The status a close payload carries, or `1005` when it carries none (§7.1.5).
///
/// `1005` is a local sentinel and must never be sent: a close that came with no status is
/// echoed with no status, not with this number.
pub fn status(payload : BytesView) -> Int32 {
  @fixed.read_u16(payload).unwrap_or(1005)
}

///|
/// The reason a close payload carries — everything after the two status bytes.
pub fn reason(payload : BytesView) -> Bytes {
  if payload.length() > 2 {
    payload[2:].to_owned()
  } else {
    b""
  }
}

///|
/// Whether a status may appear on the wire (RFC 6455 §7.4.1 and the IANA registry).
///
/// `1004` is reserved, and `1005`, `1006` and `1015` are sentinels an endpoint sets
/// locally — a peer that sends one has broken the protocol. `1012` through `1014` were
/// registered after RFC 6455 and are allowed here, because refusing a registered status
/// would break a real deployment for the sake of a closed reading of §7.4.1.
pub fn allowed(status : Int32) -> Bool {
  (status >= 1000 && status <= 1003) ||
  (status >= 1007 && status <= 1014) ||
  (status >= 3000 && status <= 4999)
}

///|
/// What a frame made of the connection: a message when it finished one, and a frame to
/// send back when the protocol owes one.
///
/// A ping owes a pong, and a close owes a close (§5.5.1). The reply comes back as a frame
/// rather than as bytes because a client has to mask what it sends and only the caller
/// has the randomness to do it with.
#derive(Eq, Debug)
pub(all) struct Step {
  message : Message?
  reply : Frame?
}

///|
/// The state of one direction: what has been assembled so far, and of what kind.
pub struct Reader {
  payload : Buffer
  mut kind : Opcode?
  limit : Int32
}

///|
/// A reader with nothing assembled.
pub fn Reader::new(limit~ : Int32 = limit) -> Reader {
  { payload: Buffer(), kind: None, limit, }
}

///|
/// How many bytes of the message in progress have been assembled.
pub fn Reader::pending(self : Reader) -> Int32 {
  self.payload.length()
}

///|
/// How many more bytes the message in progress may take before the ceiling.
///
/// A layer that expands what it is given before handing it here — the
/// permessage-deflate reader — asks this so it can stop expanding at the same
/// ceiling, rather than expand the whole frame and learn of the overrun after.
pub fn Reader::room(self : Reader) -> Int32 {
  self.limit - self.payload.length()
}

///|
/// Take one frame (RFC 6455 §5.4 for fragments, §5.5 for the control frames interleaved
/// with them).
///
/// A ping is answered with a pong carrying the same payload, a pong is dropped, and a
/// close is echoed and then reported. A data frame extends or finishes the message.
pub fn Reader::feed(self : Reader, frame : Frame) -> Step raise Refused {
  match frame.opcode {
    Ping =>
      {
        message: None,
        reply: Some({ fin: true, opcode: Pong, payload: frame.payload, }),
      }
    Pong => { message: None, reply: None, }
    Close => {
      let got = status(frame.payload[:])
      if frame.payload.length() >= 2 && !allowed(got) {
        raise Protocol(
          "a close status §7.4.1 does not allow on the wire: \{got}",
        )
      }
      let why = reason(frame.payload[:])
      if why.length() > 0 {
        let _ = @utf8.decode(why[:]) catch {
          _ => raise Payload("a close reason that is not valid UTF-8")
        }
      }
      // A close that carried no status is echoed with none: 1005 is local and must not
      // reach the wire.
      let echo = if frame.payload.length() >= 2 { close(got) } else { b"" }
      {
        message: Some(Close(status=got, reason=why)),
        reply: Some({ fin: true, opcode: Close, payload: echo, }),
      }
    }
    Text | Binary => {
      if self.kind is Some(_) {
        raise Protocol("a new data frame before the last message finished")
      }
      self.kind = Some(frame.opcode)
      self.add(frame.payload)
      if frame.fin {
        self.finish()
      } else {
        { message: None, reply: None, }
      }
    }
    Continuation => {
      if self.kind is None {
        raise Protocol("a continuation frame with no message in progress")
      }
      self.add(frame.payload)
      if frame.fin {
        self.finish()
      } else {
        { message: None, reply: None, }
      }
    }
  }
}

///|
/// Extend the message being assembled, refusing once the total passes the ceiling. A
/// per-frame check alone would not bound a message split into enough small fragments.
fn Reader::add(self : Reader, part : Bytes) -> Unit raise Refused {
  let total = self.payload.length() + part.length()
  if total > self.limit {
    raise Exceeded(limit=self.limit, got=total.to_int64())
  }
  self.payload.write_bytesview(part)
}

///|
/// Finish the message and start the next one empty.
fn Reader::finish(self : Reader) -> Step raise Refused {
  let data = self.payload.to_bytes()
  let kind = self.kind
  self.payload.reset()
  self.kind = None
  let message = if kind is Some(Binary) {
    Message::Binary(data)
  } else {
    // §8.1: a text message that is not UTF-8 fails the connection with 1007. Decoding it
    // lossily would hand the application a message the peer never sent.
    Message::Text(
      @utf8.decode(data[:]) catch {
        _ => raise Payload("a text message that is not valid UTF-8")
      },
    )
  }
  { message: Some(message), reply: None, }
}

///|
pub extend Opcode with Debug::{to_repr}

///|
pub extend Opcode with Eq::{not_equal, equal}

///|
pub extend Frame with Debug::{to_repr}

///|
pub extend Frame with Eq::{not_equal, equal}

///|
pub extend Message with Debug::{to_repr}

///|
pub extend Message with Eq::{not_equal, equal}

///|
pub extend Step with Debug::{to_repr}

///|
pub extend Step with Eq::{not_equal, equal}
