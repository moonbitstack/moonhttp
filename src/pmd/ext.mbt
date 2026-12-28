// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The extension's name on the wire (RFC 7692 §5).
pub let name : String = "permessage-deflate"

///|
/// Which end of the connection is asking, which decides whose window and whose
/// takeover flag apply (§7.1).
#derive(Eq, Debug)
pub(all) enum Role {
  Client
  Server
}

///|
pub extend Role with Eq::{equal, not_equal}

///|
pub extend Role with Debug::{to_repr}

///|
/// The four parameters of §7.1 as agreed for one connection.
#derive(Eq, Debug)
pub(all) struct Extension {
  /// The server's compressor keeps its window between messages.
  server_takeover : Bool
  /// The client's compressor keeps its window between messages.
  client_takeover : Bool
  /// The server's window, in bits (8..15).
  server_window : Int32
  /// The client's window, in bits (8..15).
  client_window : Int32
  /// Whether `client_max_window_bits` is named at all.
  client_window_named : Bool
}

///|
pub extend Extension with Eq::{equal, not_equal}

///|
pub extend Extension with Debug::{to_repr}

///|
/// The terms with nothing named: both directions keep a 32 KiB window.
pub let defaults : Extension = {
  server_takeover: true,
  client_takeover: true,
  server_window: 15,
  client_window: 15,
  client_window_named: false,
}

///|
/// Terms with these values, the rest left at their defaults.
pub fn Extension::new(
  server_takeover? : Bool,
  client_takeover? : Bool,
  server_window? : Int32,
  client_window? : Int32,
  client_window_named? : Bool,
) -> Extension {
  let terms = match server_takeover {
    Some(v) => { ..defaults, server_takeover: v, }
    None => defaults
  }
  let terms = match client_takeover {
    Some(v) => { ..terms, client_takeover: v, }
    None => terms
  }
  let terms = match server_window {
    Some(v) => { ..terms, server_window: v, }
    None => terms
  }
  let terms = match client_window {
    Some(v) => { ..terms, client_window: v, }
    None => terms
  }
  match client_window_named {
    Some(v) => { ..terms, client_window_named: v, }
    None => terms
  }
}

///|
/// The parameters as one extension value, written for `role`.
pub fn Extension::encode(self : Extension, role~ : Role) -> String {
  let out = StringBuilder()
  out.write_string(name)
  if !self.server_takeover {
    out.write_string("; server_no_context_takeover")
  }
  if !self.client_takeover {
    out.write_string("; client_no_context_takeover")
  }
  if self.server_window != 15 {
    out.write_string(
      "; server_max_window_bits=" + self.server_window.to_string(),
    )
  }
  match role {
    Client =>
      if self.client_window_named {
        if self.client_window == 15 {
          out.write_string("; client_max_window_bits")
        } else {
          out.write_string(
            "; client_max_window_bits=" + self.client_window.to_string(),
          )
        }
      }
    Server =>
      if self.client_window_named {
        out.write_string(
          "; client_max_window_bits=" + self.client_window.to_string(),
        )
      }
  }
  out.to_string()
}

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Refused(String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
/// Read one extension value, refusing unknown parameters or invalid windows.
pub fn Extension::decode(value : StringView) -> Extension raise Refused {
  let parts = pieces(value.to_owned(), ';')
  if parts.length() == 0 {
    raise Refused("empty permessage-deflate offer")
  }
  if lower(trim(parts[0])) != name {
    raise Refused("not permessage-deflate: " + parts[0])
  }
  let mut terms = defaults
  for i in 1..<parts.length() {
    let piece = trim(parts[i])
    if piece.length() == 0 {
      continue
    }
    let (key, raw) = match piece.find("=") {
      Some(at) => {
        let raw = trim(piece[at + 1:].to_owned())
        (trim(piece[:at].to_owned()), Some(unquote(raw)))
      }
      None => (piece, None)
    }
    match lower(key) {
      "server_no_context_takeover" =>
        if raw is Some(_) {
          raise Refused("server_no_context_takeover takes no value")
        } else {
          terms = { ..terms, server_takeover: false, }
        }
      "client_no_context_takeover" =>
        if raw is Some(_) {
          raise Refused("client_no_context_takeover takes no value")
        } else {
          terms = { ..terms, client_takeover: false, }
        }
      "server_max_window_bits" =>
        match raw {
          Some(text) =>
            match bits(text) {
              Some(w) => terms = { ..terms, server_window: w, }
              None => raise Refused("invalid server_max_window_bits: " + text)
            }
          None => raise Refused("server_max_window_bits requires a value")
        }
      "client_max_window_bits" =>
        match raw {
          Some(text) =>
            match bits(text) {
              Some(w) =>
                terms = {
                  ..terms,
                  client_window: w,
                  client_window_named: true,
                }
              None => raise Refused("invalid client_max_window_bits: " + text)
            }
          None => terms = { ..terms, client_window_named: true, }
        }
      other => raise Refused("unknown permessage-deflate parameter: " + other)
    }
  }
  terms
}

///|
/// A window size as §7.1.2.1 writes it: decimal, no leading zero, 8 to 15.
fn bits(text : String) -> Int32? {
  if text.length() == 0 || text.length() > 2 {
    return None
  }
  if text.length() > 1 && text[0] == '0' {
    return None
  }
  let mut value = 0
  for c in text {
    let digit = c.to_int() - 0x30
    if digit < 0 || digit > 9 {
      return None
    }
    value = value * 10 + digit
  }
  if value < 8 || value > 15 {
    return None
  }
  Some(value)
}

///|
/// Every permessage-deflate offer in a `Sec-WebSocket-Extensions` value.
pub fn offers(header : StringView) -> Array[Extension] {
  let out : Array[Extension] = []
  for piece in pieces(header.to_owned(), ',') {
    out.push(Extension::decode(piece[:])) catch {
      _ => ()
    }
  }
  out
}

///|
/// The first offer this endpoint can accept, or `None` when none fits.
pub fn Extension::agree(
  offers : ArrayView[Extension],
  support? : Extension,
) -> Extension? {
  let mine = match support {
    Some(terms) => terms
    None => defaults
  }
  for offer in offers {
    let server_window = if offer.server_window < mine.server_window {
      offer.server_window
    } else {
      mine.server_window
    }
    let (client_window, named) = if offer.client_window_named {
      let asked = if offer.client_window < mine.client_window {
        offer.client_window
      } else {
        mine.client_window
      }
      (asked, true)
    } else if mine.client_window < 15 {
      continue
    } else {
      (15, false)
    }
    return Some({
      server_takeover: offer.server_takeover && mine.server_takeover,
      client_takeover: offer.client_takeover && mine.client_takeover,
      server_window,
      client_window,
      client_window_named: named,
    })
  }
  None
}

///|
/// Whether a server's answer stays inside what this client offered (§7.1.2.2).
pub fn Extension::accepts(self : Extension, answer : Extension) -> Bool {
  if answer.client_window_named && !self.client_window_named {
    return false
  }
  if answer.server_window > self.server_window {
    return false
  }
  answer.client_window <= self.client_window
}

///|
fn pieces(text : String, sep : Char) -> Array[String] {
  let out : Array[String] = []
  let mut buf = StringBuilder()
  let mut quoted = false
  for c in text {
    if c == '"' {
      quoted = !quoted
      buf.write_char(c)
    } else if c == sep && !quoted {
      out.push(buf.to_string())
      buf = StringBuilder()
    } else {
      buf.write_char(c)
    }
  }
  out.push(buf.to_string())
  out
}

///|
fn trim(text : String) -> String {
  let mut start = 0
  let mut stop = text.length()
  while start < stop && (text[start] == ' ' || text[start] == '\t') {
    start += 1
  }
  while stop > start && (text[stop - 1] == ' ' || text[stop - 1] == '\t') {
    stop -= 1
  }
  text[start:stop].to_owned()
}

///|
fn unquote(text : String) -> String {
  if text.length() >= 2 && text[0] == '"' && text[text.length() - 1] == '"' {
    let inner = StringBuilder()
    let mut i = 1
    while i < text.length() - 1 {
      if text[i] == '\\' && i + 1 < text.length() - 1 {
        inner.write_char(text[i + 1].unsafe_to_char())
        i += 2
      } else {
        inner.write_char(text[i].unsafe_to_char())
        i += 1
      }
    }
    inner.to_string()
  } else {
    text
  }
}

///|
fn lower(text : String) -> String {
  let out = StringBuilder()
  for c in text {
    let n = c.to_int()
    out.write_char(
      if n >= 0x41 && n <= 0x5a {
        (n + 32).unsafe_to_char()
      } else {
        c
      },
    )
  }
  out.to_string()
}
