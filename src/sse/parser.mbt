// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Incremental cross-chunk Server-Sent Events parser.
///
/// Handles arbitrary chunk boundaries, including `\r` | `\n` split across chunks,
/// multi-byte UTF-8 sequences split across `push_bytes` calls, optional leading BOM,
/// and `Last-Event-ID` / `retry` stream state across frames.
pub struct Parser {
  priv raw : Bool
  priv line_buf : StringBuilder
  priv data_buf : StringBuilder
  priv comment_buf : StringBuilder
  priv mut kind : String?
  priv mut id : String?
  priv mut retry_ms : Int32?
  priv mut started : Bool
  priv mut has_data : Bool
  priv mut pending_cr : Bool
  priv mut at_start : Bool
  priv mut utf8_tail : Array[Byte]
}

///|
/// Create a new incremental SSE parser.
///
/// When `raw` is `false` (default, EventSource mode), only frames with at least
/// one `data:` line dispatch an event, `kind` defaults to `"message"`, and `id`
/// / `retry` persist across frames. When `raw` is `true`, every non-empty frame
/// is emitted as-is, matching `decode`.
pub fn Parser::new(raw~ : Bool = false) -> Parser {
  {
    raw,
    line_buf: StringBuilder(),
    data_buf: StringBuilder(),
    comment_buf: StringBuilder(),
    kind: None,
    id: None,
    retry_ms: None,
    started: false,
    has_data: false,
    pending_cr: false,
    at_start: true,
    utf8_tail: [],
  }
}

///|
/// Reset all parser buffers and stream state (`last_id`, `retry`).
pub fn Parser::reset(self : Parser) -> Unit {
  self.line_buf.reset()
  self.data_buf.reset()
  self.comment_buf.reset()
  self.kind = None
  self.id = None
  self.retry_ms = None
  self.started = false
  self.has_data = false
  self.pending_cr = false
  self.at_start = true
  self.utf8_tail = []
}

///|
/// Return the most recent valid `Last-Event-ID` seen in the stream.
pub fn Parser::last_id(self : Parser) -> String? {
  self.id
}

///|
/// Return the most recent reconnection time (`retry` in ms) seen in the stream.
pub fn Parser::retry(self : Parser) -> Int32? {
  self.retry_ms
}

///|
fn Parser::dispatch(self : Parser, out : Array[Event]) -> Unit {
  if self.raw {
    if self.started {
      let text = self.data_buf.to_string()
      out.push({
        data: if text.length() > 0 {
          text[0:text.length() - 1].to_owned()
        } else {
          text
        },
        kind: self.kind,
        id: self.id,
        retry: self.retry_ms,
        comment: if self.comment_buf.is_empty() {
          None
        } else {
          let c = self.comment_buf.to_string()
          Some(c[0:c.length() - 1].to_owned())
        },
      })
    }
    self.data_buf.reset()
    self.comment_buf.reset()
    self.kind = None
    self.id = None
    self.retry_ms = None
    self.started = false
    self.has_data = false
  } else {
    if self.has_data {
      let text = self.data_buf.to_string()
      let ev_kind = match self.kind {
        Some(k) if k != "" => k
        _ => "message"
      }
      out.push({
        data: text[0:text.length() - 1].to_owned(),
        kind: Some(ev_kind),
        id: self.id,
        retry: self.retry_ms,
        comment: None,
      })
    }
    self.data_buf.reset()
    self.comment_buf.reset()
    self.kind = None
    self.started = false
    self.has_data = false
  }
}

///|
fn Parser::feed_line(self : Parser, line : String, out : Array[Event]) -> Unit {
  if line == "" {
    self.dispatch(out)
    return
  }
  self.started = true
  let (name, value) = split(line)
  match name {
    "" =>
      if self.raw {
        self.comment_buf.write_string(value)
        self.comment_buf.write_char('\n')
      }
    "data" => {
      self.data_buf.write_string(value)
      self.data_buf.write_char('\n')
      self.has_data = true
    }
    "event" => self.kind = Some(value)
    "id" => if !value.contains_char('\u{00}') { self.id = Some(value) }
    "retry" =>
      if value.length() > 0 && all_digits(value[:]) {
        self.retry_ms = Some(@string.parse_int(value[:]) catch { _ => 0 })
      }
    _ => ()
  }
}

///|
/// Push a UTF-16 `StringView` chunk into the parser and return any completed events.
pub fn Parser::push(self : Parser, chunk : StringView) -> Array[Event] {
  let out : Array[Event] = []
  let mut i = 0
  if self.at_start && chunk.length() > 0 {
    self.at_start = false
    if chunk.at(0).to_int() == 0xFEFF {
      i = 1
    }
  }
  let mut seg_start = i
  while i < chunk.length() {
    let c = chunk.at(i).to_int()
    if self.pending_cr {
      self.pending_cr = false
      if c == 0x0A {
        i += 1
        seg_start = i
        continue
      }
    }
    if c == 0x0D {
      if i > seg_start {
        self.line_buf.write_view(chunk[seg_start:i])
      }
      let line = self.line_buf.to_string()
      self.line_buf.reset()
      self.feed_line(line, out)
      self.pending_cr = true
      i += 1
      seg_start = i
    } else if c == 0x0A {
      if i > seg_start {
        self.line_buf.write_view(chunk[seg_start:i])
      }
      let line = self.line_buf.to_string()
      self.line_buf.reset()
      self.feed_line(line, out)
      i += 1
      seg_start = i
    } else {
      i += 1
    }
  }
  if chunk.length() > seg_start {
    self.line_buf.write_view(chunk[seg_start:chunk.length()])
  }
  out
}

///|
fn utf8_seq_len(lead : Int32) -> Int32 {
  if lead < 0x80 {
    1
  } else if lead >= 0xC2 && lead <= 0xDF {
    2
  } else if lead >= 0xE0 && lead <= 0xEF {
    3
  } else if lead >= 0xF0 && lead <= 0xF4 {
    4
  } else {
    1
  }
}

///|
/// Push raw UTF-8 bytes into the parser, buffering any split multi-byte sequence
/// across chunk boundaries, and return any completed events.
pub fn Parser::push_bytes(self : Parser, chunk : BytesView) -> Array[Event] {
  if chunk.length() == 0 && self.utf8_tail.is_empty() {
    return []
  }
  let combined : Array[Byte] = []
  for b in self.utf8_tail {
    combined.push(b)
  }
  for i in 0..<chunk.length() {
    combined.push(chunk[i])
  }
  self.utf8_tail = []

  let n = combined.length()
  let mut split_at = n
  let mut back = n - 1
  let min_back = if n > 4 { n - 4 } else { 0 }
  while back >= min_back {
    let b = combined[back].to_int()
    if (b & 0xC0) != 0x80 {
      let need = utf8_seq_len(b)
      if n - back < need {
        split_at = back
      }
      break
    }
    back -= 1
  }
  for i in split_at..<n {
    self.utf8_tail.push(combined[i])
  }
  if split_at == 0 {
    return []
  }
  let prefix = Bytes::from_array(combined[:split_at])
  let text = @utf8.decode_lossy(prefix[:])
  self.push(text[:])
}

///|
/// Flush any trailing buffered UTF-8 bytes and return remaining completed events.
/// Incomplete frames without a terminating blank line are discarded per the SSE spec.
pub fn Parser::finish(self : Parser) -> Array[Event] {
  let out : Array[Event] = []
  if !self.utf8_tail.is_empty() {
    let tail = Bytes::from_array(self.utf8_tail[:])
    self.utf8_tail = []
    let text = @utf8.decode_lossy(tail[:])
    for ev in self.push(text[:]) {
      out.push(ev)
    }
  }
  out
}
