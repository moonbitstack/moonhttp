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
