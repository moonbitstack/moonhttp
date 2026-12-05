// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A protocol violation, carrying the status the connection must then be failed with
/// (RFC 6455 §7.4.1, §7.1.7).
///
/// This is not end of stream: a peer that simply stops sending has not violated anything,
/// and the connection closes without a status.
#derive(Eq, Debug)
pub(all) suberror Refused {
  /// The peer broke the framing: a set RSV bit with no extension negotiated, a reserved
  /// opcode, a client frame that is not masked, a control frame that is fragmented or
  /// longer than 125 bytes, a continuation with no message in progress, or a new data
  /// frame before the last one finished.
  Protocol(String)
  /// A text message or close reason whose bytes are not UTF-8 (§8.1), or a close code
  /// §7.4.1 does not allow on the wire.
  Payload(String)
  /// The peer announced or sent more than this endpoint accepts.
  Exceeded(limit~ : Int32, got~ : Int64)
}

///|
/// The §7.4.1 status a violation is closed with: `1002` for framing, `1007` for payload,
/// `1009` for size.
pub fn Refused::status(self : Refused) -> Int32 {
  match self {
    Protocol(_) => 1002
    Payload(_) => 1007
    Exceeded(..) => 1009
  }
}

///|
/// A refusal prints as the fault it is, with the code the wire will carry.
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Protocol(m) => logger.write_string("Protocol(1002, " + m + ")")
    Payload(m) => logger.write_string("Payload(1007, " + m + ")")
    Exceeded(limit~, got~) =>
      logger.write_string("Exceeded(1009, limit=\{limit}, got=\{got})")
  }
}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Refused with Show::{to_string, output}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
/// How many bytes of payload this endpoint accepts, in one frame and in a message
/// reassembled from many.
///
/// Sixteen mebibytes is uvicorn's `--ws-max-size`. The ceiling has to bound the
/// reassembled message and not only each fragment, because a message split into enough
/// small frames would otherwise pass every per-frame check and still exhaust memory.
pub let limit : Int32 = 16 * 1024 * 1024

///|
/// A frame opcode (RFC 6455 §5.2): the three data opcodes and the three control ones.
#derive(Eq, Debug)
pub(all) enum Opcode {
  Continuation
  Text
  Binary
  Close
  Ping
  Pong
}

///|
/// The four-bit value on the wire.
pub fn Opcode::code(self : Opcode) -> Int32 {
  match self {
    Continuation => 0x0
    Text => 0x1
    Binary => 0x2
    Close => 0x8
    Ping => 0x9
    Pong => 0xa
  }
}

///|
/// The opcode a wire value names, or `None` when §5.2 reserves it.
pub fn Opcode::of(code : Int32) -> Opcode? {
  match code {
    0x0 => Some(Continuation)
    0x1 => Some(Text)
    0x2 => Some(Binary)
    0x8 => Some(Close)
    0x9 => Some(Ping)
    0xa => Some(Pong)
    _ => None
  }
}

///|
/// Whether this is a control opcode, which §5.5 holds to tighter rules than a data
/// frame: at most 125 bytes of payload, and never fragmented.
pub fn Opcode::is_control(self : Opcode) -> Bool {
  match self {
    Close | Ping | Pong => true
    Continuation | Text | Binary => false
  }
}

///|
/// A frame (RFC 6455 §5.2): its FIN bit, its opcode, and its payload already unmasked.
#derive(Eq, Debug)
pub(all) struct Frame {
  fin : Bool
  opcode : Opcode
  payload : Bytes
}

///|
/// A frame on the wire (RFC 6455 §5.2).
///
/// A four-byte `mask` sets the MASK bit and masks the payload. A client must mask every
/// frame and a server must mask none (§5.1), and the key has to be unpredictable, so it
/// comes from the caller: this package has no randomness and should not pretend to.
///
/// The length takes the shortest of the three forms — seven bits up to 125, sixteen bits
/// under `126`, sixty-four under `127`.
pub fn Frame::encode(self : Frame, mask~ : Bytes = b"") -> Bytes {
  encoded(self, mask~, rsv1=false)
}

///|
/// The frame with RSV1 set, for a connection where an extension has claimed the bit
/// (RFC 7692 §6).
///
/// The bit is not part of `Frame` because it is not part of §5.2's frame: it means
/// whatever the negotiated extension says it means, and a frame carrying one is
/// only readable by a peer that agreed to that extension.
pub fn Frame::encode_extension(
  self : Frame,
  mask~ : Bytes = b"",
  rsv1~ : Bool = false,
) -> Bytes {
  encoded(self, mask~, rsv1~)
}

///|
/// The frame as §5.2 lays it out, with the RSV bits a caller asked for.
fn encoded(frame : Frame, mask~ : Bytes, rsv1~ : Bool = false) -> Bytes {
  let buf = Buffer()
  let mut first = (if frame.fin { 0x80 } else { 0 }) | frame.opcode.code()
  if rsv1 {
    first = first | 0x40
  }
  buf.write_byte(first.to_byte())
  let masked = mask.length() == 4
  let n = frame.payload.length()
  let flag = if masked { 0x80 } else { 0 }
  if n <= 125 {
    buf.write_byte((flag | n).to_byte())
  } else if n <= 0xffff {
    buf.write_byte((flag | 126).to_byte())
    @fixed.write_u16(buf, n)
  } else {
    buf.write_byte((flag | 127).to_byte())
    @fixed.write_u64(buf, n.to_int64().reinterpret_as_uint64())
  }
  if masked {
    buf.write_bytesview(mask)
    for i = 0; i < n; i = i + 1 {
      buf.write_byte(
        (frame.payload[i].to_int() ^ mask[i % 4].to_int()).to_byte(),
      )
    }
  } else {
    buf.write_bytesview(frame.payload)
  }
  buf.to_bytes()
}

///|
/// Check a frame's first two bytes and its announced length, answering with the opcode.
///
/// `client` says the frames being read came from a client, whose frames must be masked
/// (§5.1); a server's must not be, and reading those takes `client=false`.
///
/// Run this before reading the payload. It is the length check that keeps a sixty-four
/// bit length from being truncated into a short allocation, and keeps an honest but
/// enormous one from being allocated at all — the sign bit included, which §5.2 reserves.
pub fn check(
  b0 : Int32,
  b1 : Int32,
  len : Int64,
  client~ : Bool,
  limit~ : Int32 = limit,
) -> Opcode raise Refused {
  if (b0 & 0x70) != 0 {
    raise Protocol("an RSV bit is set with no extension negotiated")
  }
  framing(b0, b1, len, client~, limit~)
}

///|
/// Check a frame's first two bytes when an extension has claimed RSV1, answering with
/// the opcode and whether the bit was set (RFC 7692 §6).
///
/// The bit belongs to an extension negotiated for the whole connection, so a caller
/// that has none must not read frames this way; `check` is that caller.
///
/// What the bit may say is narrower than a data frame: §6.1 forbids it on control
/// frames and on a continuation, whose RSV bits belong to whichever frame started the
/// message. Both are refused here, which leaves the extension only the question of
/// what a set bit on a first data frame means.
pub fn check_extension(
  b0 : Int32,
  b1 : Int32,
  len : Int64,
  client~ : Bool,
  limit~ : Int32 = limit,
) -> (Opcode, Bool) raise Refused {
  if (b0 & 0x30) != 0 {
    raise Protocol("an RSV bit is set that no extension claimed")
  }
  let rsv1 = (b0 & 0x40) != 0
  let opcode = framing(b0, b1, len, client~, limit~)
  if rsv1 && (opcode.is_control() || opcode is Continuation) {
    raise Protocol("RSV1 on a control frame or on a continuation")
  }
  (opcode, rsv1)
}

///|
/// The framing rules of §5.2 and §5.5 that do not depend on the RSV bits.
fn framing(
  b0 : Int32,
  b1 : Int32,
  len : Int64,
  client~ : Bool,
  limit~ : Int32,
) -> Opcode raise Refused {
  guard Opcode::of(b0 & 0x0f) is Some(opcode) else {
    raise Protocol("a reserved opcode")
  }
  if client && (b1 & 0x80) == 0 {
    raise Protocol("a client frame that is not masked")
  }
  if opcode.is_control() {
    if len > 125L {
      raise Protocol("a control frame carrying more than 125 bytes")
    }
    if (b0 & 0x80) == 0 {
      raise Protocol("a fragmented control frame")
    }
  }
  if len < 0L || len > limit.to_int64() {
    raise Exceeded(limit~, got=len)
  }
  opcode
}

///|
/// One frame at the start of `b`, with its payload unmasked, and how many bytes it took.
///
/// `None` means `b` does not hold a whole frame yet, so a caller feeds it more and asks
/// again. A frame that breaks the rules is refused rather than answered `None`, so a
/// violation is never mistaken for a short buffer.
pub fn decode(
  b : BytesView,
  client~ : Bool = true,
  limit~ : Int32 = limit,
) -> (Frame, Int32)? raise Refused {
  match decoded(b, client~, limit~, false) {
    Some((frame, used, _)) => Some((frame, used))
    None => None
  }
}

///|
/// One frame at the start of `b`, read under an extension that claimed RSV1, with the
/// bit's value reported alongside (RFC 7692 §6).
///
/// Everything `decode` says about a short buffer and a broken frame holds here too;
/// what is added is that RSV1 is allowed on a first data frame, and is that
/// extension's to interpret.
pub fn decode_extension(
  b : BytesView,
  client~ : Bool = true,
  limit~ : Int32 = limit,
) -> (Frame, Int32, Bool)? raise Refused {
  decoded(b, client~, limit~, true)
}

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
