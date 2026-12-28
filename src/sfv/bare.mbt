// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Cursor::read_number(self : Cursor) -> BareItem raise Refused {
  let start = self.pos
  let neg = if self.peek() == b'-' {
    self.pos += 1
    true
  } else {
    false
  }
  if self.eof() || !is_digit(self.peek()) {
    raise Syntax(at=start, what="invalid number")
  }
  let mut int_val = 0L
  let mut int_digits = 0
  while !self.eof() && is_digit(self.peek()) {
    int_digits += 1
    if int_digits > 15 {
      raise Overflow("integer exceeds 15 digits")
    }
    int_val = int_val * 10L + (self.peek().to_int() - 0x30).to_int64()
    self.pos += 1
  }
  if !self.eof() && self.peek() == b'.' {
    if int_digits > 12 {
      raise Overflow("decimal integer part exceeds 12 digits")
    }
    self.pos += 1
    let mut frac = 0L
    let mut frac_digits = 0
    while !self.eof() && is_digit(self.peek()) {
      frac_digits += 1
      if frac_digits > 3 {
        raise Overflow("decimal fractional part exceeds 3 digits")
      }
      frac = frac * 10L + (self.peek().to_int() - 0x30).to_int64()
      self.pos += 1
    }
    if frac_digits == 0 {
      raise Syntax(at=self.pos, what="trailing decimal point")
    }
    while frac_digits < 3 {
      frac *= 10L
      frac_digits += 1
    }
    let scaled = int_val * 1000L + frac
    Decimal(if neg { -scaled } else { scaled })
  } else {
    Int(if neg { -int_val } else { int_val })
  }
}

///|
fn Cursor::read_string(self : Cursor) -> String raise Refused {
  self.pos += 1
  let out = StringBuilder()
  while !self.eof() {
    let b = self.peek()
    self.pos += 1
    if b == b'\\' {
      if self.eof() {
        raise Syntax(at=self.pos, what="unterminated escape")
      }
      let esc = self.peek()
      self.pos += 1
      if esc != b'"' && esc != b'\\' {
        raise Syntax(at=self.pos - 1, what="invalid escape sequence")
      }
      out.write_char(esc.to_int().unsafe_to_char())
    } else if b == b'"' {
      return out.to_string()
    } else if b < b'\x20' || b > b'\x7e' {
      raise Syntax(at=self.pos - 1, what="non-printable character in string")
    } else {
      out.write_char(b.to_int().unsafe_to_char())
    }
  }
  raise Syntax(at=self.pos, what="unterminated string")
}

///|
fn Cursor::read_token(self : Cursor) -> String {
  let start = self.pos
  self.pos += 1
  while !self.eof() {
    let b = self.peek()
    if is_tchar(b) || b == b':' || b == b'/' {
      self.pos += 1
    } else {
      break
    }
  }
  self.src[start:self.pos].to_owned()
}

///|
fn Cursor::read_bytes(self : Cursor) -> Bytes raise Refused {
  self.pos += 1
  let start = self.pos
  while !self.eof() && self.peek() != b':' {
    self.pos += 1
  }
  if self.eof() {
    raise Syntax(at=self.pos, what="unterminated byte sequence")
  }
  let b64 = self.src[start:self.pos].to_owned()
  self.pos += 1
  @base64.decode(b64[:]) catch {
    _ => raise Syntax(at=start, what="invalid base64 byte sequence")
  }
}

///|
fn Cursor::read_bool(self : Cursor) -> Bool raise Refused {
  self.pos += 1
  if self.eof() {
    raise Syntax(at=self.pos, what="expected '0' or '1' after '?'")
  }
  let b = self.peek()
  self.pos += 1
  if b == b'1' {
    true
  } else if b == b'0' {
    false
  } else {
    raise Syntax(at=self.pos - 1, what="invalid boolean literal")
  }
}

///|
fn Cursor::read_date(self : Cursor) -> @moondate.Moment raise Refused {
  self.pos += 1
  match self.read_number() {
    Int(secs) => @moondate.Moment::of_epoch(secs)
    _ => raise Syntax(at=self.pos, what="date must be an integer timestamp")
  }
}

///|
fn hex_val(b : Byte) -> Int32 {
  if b >= b'0' && b <= b'9' {
    b.to_int() - 0x30
  } else if b >= b'a' && b <= b'f' {
    b.to_int() - 0x57
  } else {
    -1
  }
}

///|
fn Cursor::read_display(self : Cursor) -> String raise Refused {
  self.pos += 1
  if self.eof() || self.peek() != b'"' {
    raise Syntax(at=self.pos, what="expected '\"' after '%'")
  }
  self.pos += 1
  let bytes : Array[Byte] = []
  while !self.eof() {
    let b = self.peek()
    self.pos += 1
    if b == b'%' {
      if self.pos + 2 > self.src.length() {
        raise Syntax(at=self.pos, what="truncated percent-escape")
      }
      let hi = hex_val(self.src[self.pos].to_byte())
      let lo = hex_val(self.src[self.pos + 1].to_byte())
      if hi < 0 || lo < 0 {
        raise Syntax(
          at=self.pos,
          what="invalid lowercase hex in display string",
        )
      }
      self.pos += 2
      bytes.push(((hi << 4) | lo).to_byte())
    } else if b == b'"' {
      return decode_utf8(Bytes::from_array(bytes))
    } else if b < b'\x20' || b > b'\x7e' {
      raise Syntax(at=self.pos - 1, what="non-ASCII byte in display string")
    } else {
      bytes.push(b)
    }
  }
  raise Syntax(at=self.pos, what="unterminated display string")
}

///|
fn decode_utf8(data : Bytes) -> String raise Refused {
  let out = StringBuilder()
  let mut i = 0
  let n = data.length()
  while i < n {
    let b0 = data[i].to_int()
    if b0 < 0x80 {
      out.write_char(b0.unsafe_to_char())
      i += 1
    } else if b0 >= 0xc2 && b0 <= 0xdf && i + 1 < n {
      let b1 = data[i + 1].to_int()
      if (b1 & 0xc0) != 0x80 {
        raise Syntax(at=i, what="invalid utf8 in display string")
      }
      out.write_char((((b0 & 0x1f) << 6) | (b1 & 0x3f)).unsafe_to_char())
      i += 2
    } else if b0 >= 0xe0 && b0 <= 0xef && i + 2 < n {
      let b1 = data[i + 1].to_int()
      let b2 = data[i + 2].to_int()
      if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 {
        raise Syntax(at=i, what="invalid utf8 in display string")
      }
      out.write_char(
        (((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f)).unsafe_to_char(),
      )
      i += 3
    } else if b0 >= 0xf0 && b0 <= 0xf4 && i + 3 < n {
      let b1 = data[i + 1].to_int()
      let b2 = data[i + 2].to_int()
      let b3 = data[i + 3].to_int()
      if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 {
        raise Syntax(at=i, what="invalid utf8 in display string")
      }
      out.write_char(
        (((b0 & 0x07) << 18) |
        ((b1 & 0x3f) << 12) |
        ((b2 & 0x3f) << 6) |
        (b3 & 0x3f)).unsafe_to_char(),
      )
      i += 4
    } else {
      raise Syntax(at=i, what="invalid utf8 in display string")
    }
  }
  out.to_string()
}
