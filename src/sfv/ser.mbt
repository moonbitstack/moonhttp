// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Serialize an RFC 9651 Structured Field Item canonically.
pub fn serialize_item(item : SfvItem) -> String {
  let out = StringBuilder()
  write_item(out, item)
  out.to_string()
}

///|
/// Serialize an RFC 9651 Structured Field List canonically.
pub fn serialize_list(list : SfvList) -> String {
  let out = StringBuilder()
  for i in 0..<list.items.length() {
    if i > 0 {
      out.write_string(", ")
    }
    write_member(out, list.items[i])
  }
  out.to_string()
}

///|
/// Serialize an RFC 9651 Structured Field Dictionary canonically.
pub fn serialize_dict(dict : SfvDict) -> String {
  let out = StringBuilder()
  for i in 0..<dict.entries.length() {
    if i > 0 {
      out.write_string(", ")
    }
    let (key, entry) = dict.entries[i]
    out.write_string(key)
    match entry {
      Item({ value: Bool(true), params, }) => write_params(out, params)
      other => {
        out.write_char('=')
        write_member(out, other)
      }
    }
  }
  out.to_string()
}

///|
fn write_member(out : StringBuilder, entry : Member) -> Unit {
  match entry {
    Item(item) => write_item(out, item)
    Inner(inner) => {
      out.write_char('(')
      for i in 0..<inner.items.length() {
        if i > 0 {
          out.write_char(' ')
        }
        write_item(out, inner.items[i])
      }
      out.write_char(')')
      write_params(out, inner.params)
    }
  }
}

///|
fn write_item(out : StringBuilder, item : SfvItem) -> Unit {
  write_bare(out, item.value)
  write_params(out, item.params)
}

///|
fn write_params(out : StringBuilder, params : Params) -> Unit {
  for pair in params.items {
    out.write_char(';')
    out.write_string(pair.0)
    match pair.1 {
      Bool(true) => ()
      other => {
        out.write_char('=')
        write_bare(out, other)
      }
    }
  }
}

///|
fn write_bare(out : StringBuilder, value : BareItem) -> Unit {
  match value {
    Int(n) => out.write_string(n.to_string())
    Decimal(scaled) => {
      let neg = scaled < 0L
      let abs = if neg { -scaled } else { scaled }
      if neg {
        out.write_char('-')
      }
      let whole = abs / 1000L
      let mut frac = abs % 1000L
      out.write_string(whole.to_string())
      out.write_char('.')
      if frac == 0L {
        out.write_char('0')
      } else {
        let mut digits = 3
        while frac % 10L == 0L {
          frac /= 10L
          digits -= 1
        }
        let s = frac.to_string()
        for _ in 0..<(digits - s.length()) {
          out.write_char('0')
        }
        out.write_string(s)
      }
    }
    Str(s) => {
      out.write_char('"')
      for ch in s {
        if ch == '"' || ch == '\\' {
          out.write_char('\\')
        }
        out.write_char(ch)
      }
      out.write_char('"')
    }
    Token(t) => out.write_string(t)
    Bytes(data) => {
      out.write_char(':')
      out.write_string(@base64.encode(data[:]))
      out.write_char(':')
    }
    Bool(b) => out.write_string(if b { "?1" } else { "?0" })
    Date(moment) => {
      out.write_char('@')
      let secs = match moment.epoch() {
        Some(s) => s
        None => 0L
      }
      out.write_string(secs.to_string())
    }
    DisplayString(s) => {
      out.write_string("%\"")
      let hex = "0123456789abcdef"
      for ch in s {
        let cp = ch.to_int()
        if cp >= 0x20 && cp <= 0x7e && cp != 0x22 && cp != 0x25 {
          out.write_char(ch)
        } else {
          let buf : Array[Int32] = []
          if cp < 0x80 {
            buf.push(cp)
          } else if cp < 0x800 {
            buf.push(0xc0 | (cp >> 6))
            buf.push(0x80 | (cp & 0x3f))
          } else if cp < 0x10000 {
            buf.push(0xe0 | (cp >> 12))
            buf.push(0x80 | ((cp >> 6) & 0x3f))
            buf.push(0x80 | (cp & 0x3f))
          } else {
            buf.push(0xf0 | (cp >> 18))
            buf.push(0x80 | ((cp >> 12) & 0x3f))
            buf.push(0x80 | ((cp >> 6) & 0x3f))
            buf.push(0x80 | (cp & 0x3f))
          }
          for byte in buf {
            out.write_char('%')
            out.write_char(hex[byte >> 4].unsafe_to_char())
            out.write_char(hex[byte & 0xf].unsafe_to_char())
          }
        }
      }
      out.write_char('"')
    }
  }
}
