// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The four-octet sync-flush trailer removed on send and restored on receive
/// (RFC 7692 §7.2.1–§7.2.2).
let sync_tail : Bytes = b"\x00\x00\xff\xff"

///|
/// Reading one direction: frames decompressed incrementally via `@moonzip/deflate`.
pub struct Reader {
  inner : @ws.Reader
  inflater : @zip.Reader
  frag_buf : Buffer
  takeover : Bool
  limit : Int32
  mut compressed : Bool
  mut in_message : Bool
  mut msg_out : Int32
}

///|
/// A reader for one direction under the agreed terms.
pub fn Reader::new(
  extension? : Extension,
  role~ : Role = Server,
  limit~ : Int32 = @ws.limit,
) -> Reader {
  let terms = match extension {
    Some(terms) => terms
    None => defaults
  }
  let (takeover, bits) = match role {
    Client => (terms.server_takeover, terms.server_window)
    Server => (terms.client_takeover, terms.client_window)
  }
  let window = 1 << bits
  let cap = if limit < 0 { -1 } else { limit + window }
  {
    inner: @ws.Reader::new(limit~),
    inflater: @zip.Reader::new(limit=cap, window~),
    frag_buf: Buffer(),
    takeover,
    limit,
    compressed: false,
    in_message: false,
    msg_out: 0,
  }
}

///|
/// Take one frame with its RSV1 bit and answer as `ws.Reader` does.
pub fn Reader::feed(
  self : Reader,
  frame : @ws.Frame,
  compressed~ : Bool = false,
) -> @ws.Step raise @ws.Refused {
  if frame.opcode.is_control() {
    return self.inner.feed(frame)
  }
  let first = !(frame.opcode is Continuation)
  if first {
    if self.in_message {
      raise @ws.Protocol("a new data frame before the last message finished")
    }
    self.in_message = true
    self.compressed = compressed
    self.msg_out = 0
  }
  let payload = if self.compressed {
    self.inflate(frame.payload, more=!frame.fin)
  } else {
    frame.payload
  }
  let step = self.inner.feed({ fin: frame.fin, opcode: frame.opcode, payload, })
  if frame.fin {
    self.in_message = false
    self.compressed = false
    self.msg_out = 0
    self.frag_buf.reset()
  }
  step
}

///|
/// Minimum buffered fragment size before calling `@zip.Reader::push`, avoiding
/// repeated 32 KiB window allocations on tiny continuation frames.
let frag_flush_bytes : Int32 = 8192

///|
/// Expand one fragment of a compressed message against the remaining room.
fn Reader::inflate(
  self : Reader,
  payload : Bytes,
  more~ : Bool,
) -> Bytes raise @ws.Refused {
  let room = self.inner.room()
  let expanded = if more {
    self.frag_buf.write_bytesview(payload[:])
    if self.frag_buf.length() < frag_flush_bytes {
      return b""
    }
    let chunk = self.frag_buf.to_bytes()
    self.frag_buf.reset()
    self.inflater.push(chunk[:]) catch {
      @moonzip.Exceeded(..) =>
        raise @ws.Exceeded(limit=self.limit, got=(self.limit + 1).to_int64())
      _ => raise @ws.Payload("a message that does not decompress")
    }
  } else {
    let joined = Buffer()
    if self.frag_buf.length() > 0 {
      joined.write_bytesview(self.frag_buf.to_bytes()[:])
      self.frag_buf.reset()
    }
    joined.write_bytesview(payload[:])
    joined.write_bytesview(sync_tail[:])
    let out = self.inflater.flush(joined.to_bytes()[:]) catch {
      @moonzip.Exceeded(..) =>
        raise @ws.Exceeded(limit=self.limit, got=(self.limit + 1).to_int64())
      _ => raise @ws.Payload("a message that does not decompress")
    }
    if !self.takeover {
      self.inflater.reset()
    }
    out
  }
  self.msg_out += expanded.length()
  if expanded.length() > room {
    raise @ws.Exceeded(
      limit=self.inner.pending() + room,
      got=(self.inner.pending() + expanded.length()).to_int64(),
    )
  }
  expanded
}

///|
/// Writing one direction: messages compressed via `@moonzip/deflate`.
pub struct Writer {
  deflater : @zip.Writer
  takeover : Bool
  threshold : Int32
}

///|
/// A writer for one direction under the agreed terms.
pub fn Writer::new(
  extension? : Extension,
  role~ : Role = Server,
  threshold~ : Int32 = 0,
  level~ : Int32 = 1,
) -> Writer {
  let terms = match extension {
    Some(terms) => terms
    None => defaults
  }
  let (takeover, bits) = match role {
    Client => (terms.client_takeover, terms.client_window)
    Server => (terms.server_takeover, terms.server_window)
  }
  let window = 1 << bits
  { deflater: @zip.Writer::new(level~, window~), takeover, threshold, }
}

///|
/// Compress one data frame and return `(frame, rsv1)`.
///
/// Control frames and payloads shorter than `threshold` are returned untouched.
pub fn Writer::frame(
  self : Writer,
  opcode : @ws.Opcode,
  payload : BytesView,
  fin~ : Bool = true,
) -> (@ws.Frame, Bool) {
  if opcode.is_control() || payload.length() < self.threshold {
    return ({ fin, opcode, payload: payload.to_owned(), }, false)
  }
  if !self.takeover &&
    fin &&
    payload.length() >= 4096 &&
    !compressible_sample(payload) {
    self.deflater.reset()
    return ({ fin, opcode, payload: stored_segment(payload), }, true)
  }
  let out = Buffer()
  let pushed = self.deflater.push(payload) catch {
    _ => return ({ fin, opcode, payload: payload.to_owned(), }, false)
  }
  let flushed = self.deflater.flush() catch {
    _ => return ({ fin, opcode, payload: payload.to_owned(), }, false)
  }
  out.write_bytesview(pushed[:])
  out.write_bytesview(flushed[:])
  if !self.takeover {
    self.deflater.reset()
  }
  let raw = out.to_bytes()
  let trimmed = if has_sync_tail(raw) {
    raw[:raw.length() - 4].to_owned()
  } else {
    raw
  }
  ({ fin, opcode, payload: trimmed, }, true)
}

///|
/// Two-signal compressibility check across up to 4,096 sampled positions:
/// exact 3-byte repeats, or skewed byte histogram (`<= 224` distinct symbols
/// or a single symbol taking `>= 1/64` of samples).
fn compressible_sample(data : BytesView) -> Bool {
  let n = data.length()
  if n < 8 {
    return true
  }
  let stride = if n > 4096 { n / 4096 } else { 1 }
  let table = FixedArray::make(4096, -1)
  let hist = FixedArray::make(256, 0)
  let mut hits = 0
  let mut sampled = 0
  let mut i = 0
  while i + 3 <= n && sampled < 4096 {
    let b0 = data[i].to_int()
    let b1 = data[i + 1].to_int()
    let b2 = data[i + 2].to_int()
    let h = ((b0 << 10) ^ (b1 << 5) ^ b2) & 0xfff
    let prev = table.unsafe_get(h)
    if prev >= 0 &&
      data[prev] == data[i] &&
      data[prev + 1] == data[i + 1] &&
      data[prev + 2] == data[i + 2] {
      hits += 1
    }
    table.unsafe_set(h, i)
    hist.unsafe_set(b0, hist.unsafe_get(b0) + 1)
    i += stride
    sampled += 1
  }
  if hits * 64 >= sampled {
    return true
  }
  let mut max_count = 0
  for s in 0..<256 {
    let c = hist.unsafe_get(s)
    if c > max_count {
      max_count = c
    }
  }
  max_count * 32 >= sampled
}

///|
/// Emit non-final RFC 1951 §3.2.4 stored blocks plus the RFC 7692 §7.2.1 sync
/// flush header (`0x00`, with `00 00 ff ff` already stripped).
fn stored_segment(payload : BytesView) -> Bytes {
  let n = payload.length()
  let blocks = (n + 65534) / 65535
  let out = Buffer(capacity=n + 5 * blocks + 1)
  let mut at = 0
  while at < n {
    let chunk = if n - at < 65535 { n - at } else { 65535 }
    let nlen = chunk ^ 0xffff
    out.write_byte(b'\x00')
    out.write_byte((chunk & 0xff).to_byte())
    out.write_byte(((chunk >> 8) & 0xff).to_byte())
    out.write_byte((nlen & 0xff).to_byte())
    out.write_byte(((nlen >> 8) & 0xff).to_byte())
    out.write_bytesview(payload[at:at + chunk])
    at += chunk
  }
  out.write_byte(b'\x00')
  out.to_bytes()
}

///|
fn has_sync_tail(data : Bytes) -> Bool {
  let n = data.length()
  n >= 4 &&
  data[n - 4] == b'\x00' &&
  data[n - 3] == b'\x00' &&
  data[n - 2] == b'\xff' &&
  data[n - 1] == b'\xff'
}
