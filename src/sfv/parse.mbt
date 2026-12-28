// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
priv struct Cursor {
  src : String
  mut pos : Int32
}

///|
fn Cursor::eof(self : Cursor) -> Bool {
  self.pos >= self.src.length()
}

///|
fn Cursor::peek(self : Cursor) -> Byte {
  self.src[self.pos].to_byte()
}

///|
fn Cursor::skip_sp(self : Cursor) -> Unit {
  while !self.eof() && self.peek() == b' ' {
    self.pos += 1
  }
}

///|
fn Cursor::skip_ows(self : Cursor) -> Unit {
  while !self.eof() && (self.peek() == b' ' || self.peek() == b'\t') {
    self.pos += 1
  }
}

///|
fn is_digit(b : Byte) -> Bool {
  b >= b'0' && b <= b'9'
}

///|
fn is_lcalpha(b : Byte) -> Bool {
  b >= b'a' && b <= b'z'
}

///|
fn is_alpha(b : Byte) -> Bool {
  (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z')
}

///|
fn is_key_char(b : Byte) -> Bool {
  is_lcalpha(b) ||
  is_digit(b) ||
  b == b'_' ||
  b == b'-' ||
  b == b'.' ||
  b == b'*'
}

///|
fn is_tchar(b : Byte) -> Bool {
  is_alpha(b) ||
  is_digit(b) ||
  b == b'!' ||
  b == b'#' ||
  b == b'$' ||
  b == b'%' ||
  b == b'&' ||
  b == b'\'' ||
  b == b'*' ||
  b == b'+' ||
  b == b'-' ||
  b == b'.' ||
  b == b'^' ||
  b == b'_' ||
  b == b'`' ||
  b == b'|' ||
  b == b'~'
}

///|
/// Parse an RFC 9651 Structured Field Item.
pub fn parse_item(input : StringView) -> SfvItem raise Refused {
  let c = { src: input.to_owned(), pos: 0, }
  c.skip_sp()
  let item = c.read_item()
  c.skip_sp()
  if !c.eof() {
    raise Syntax(at=c.pos, what="trailing characters after item")
  }
  item
}

///|
/// Parse an RFC 9651 Structured Field List.
pub fn parse_list(input : StringView) -> SfvList raise Refused {
  let c = { src: input.to_owned(), pos: 0, }
  c.skip_sp()
  let items : Array[Member] = []
  while !c.eof() {
    items.push(c.read_member())
    c.skip_ows()
    if c.eof() {
      break
    }
    if c.peek() != b',' {
      raise Syntax(at=c.pos, what="expected ',' in list")
    }
    c.pos += 1
    c.skip_ows()
    if c.eof() {
      raise Syntax(at=c.pos, what="trailing comma in list")
    }
  }
  { items, }
}

///|
/// Parse an RFC 9651 Structured Field Dictionary.
pub fn parse_dict(input : StringView) -> SfvDict raise Refused {
  let c = { src: input.to_owned(), pos: 0, }
  c.skip_sp()
  let dict = SfvDict::new()
  while !c.eof() {
    let key = c.read_key()
    let entry = if !c.eof() && c.peek() == b'=' {
      c.pos += 1
      c.read_member()
    } else {
      Member::Item({ value: Bool(true), params: c.read_params(), })
    }
    dict.set(key, entry)
    c.skip_ows()
    if c.eof() {
      break
    }
    if c.peek() != b',' {
      raise Syntax(at=c.pos, what="expected ',' in dictionary")
    }
    c.pos += 1
    c.skip_ows()
    if c.eof() {
      raise Syntax(at=c.pos, what="trailing comma in dictionary")
    }
  }
  dict
}

///|
fn Cursor::read_member(self : Cursor) -> Member raise Refused {
  if !self.eof() && self.peek() == b'(' {
    Member::Inner(self.read_inner_list())
  } else {
    Member::Item(self.read_item())
  }
}

///|
fn Cursor::read_inner_list(self : Cursor) -> InnerList raise Refused {
  self.pos += 1
  let items : Array[SfvItem] = []
  while !self.eof() {
    self.skip_sp()
    if self.eof() {
      raise Syntax(at=self.pos, what="unterminated inner list")
    }
    if self.peek() == b')' {
      self.pos += 1
      return { items, params: self.read_params(), }
    }
    items.push(self.read_item())
    if !self.eof() && self.peek() != b' ' && self.peek() != b')' {
      raise Syntax(at=self.pos, what="expected space or ')' in inner list")
    }
  }
  raise Syntax(at=self.pos, what="unterminated inner list")
}

///|
fn Cursor::read_item(self : Cursor) -> SfvItem raise Refused {
  let value = self.read_bare()
  let params = self.read_params()
  { value, params, }
}

///|
fn Cursor::read_params(self : Cursor) -> Params raise Refused {
  let params = Params::empty()
  while !self.eof() && self.peek() == b';' {
    self.pos += 1
    self.skip_sp()
    let key = self.read_key()
    let val = if !self.eof() && self.peek() == b'=' {
      self.pos += 1
      self.read_bare()
    } else {
      Bool(true)
    }
    params.set(key, val)
  }
  params
}

///|
fn Cursor::read_key(self : Cursor) -> String raise Refused {
  if self.eof() {
    raise Syntax(at=self.pos, what="expected key")
  }
  let first = self.peek()
  if !is_lcalpha(first) && first != b'*' {
    raise Syntax(at=self.pos, what="invalid key start")
  }
  let start = self.pos
  self.pos += 1
  while !self.eof() && is_key_char(self.peek()) {
    self.pos += 1
  }
  self.src[start:self.pos].to_owned()
}

///|
fn Cursor::read_bare(self : Cursor) -> BareItem raise Refused {
  if self.eof() {
    raise Syntax(at=self.pos, what="expected bare item")
  }
  let b = self.peek()
  if b == b'-' || is_digit(b) {
    self.read_number()
  } else if b == b'"' {
    Str(self.read_string())
  } else if b == b':' {
    Bytes(self.read_bytes())
  } else if b == b'?' {
    Bool(self.read_bool())
  } else if b == b'@' {
    Date(self.read_date())
  } else if b == b'%' {
    DisplayString(self.read_display())
  } else if is_alpha(b) || b == b'*' {
    Token(self.read_token())
  } else {
    raise Syntax(at=self.pos, what="unexpected character in bare item")
  }
}
