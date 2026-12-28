// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Open extension seam for custom HTTP/2, HTTP/3 frames and WebSocket
/// `Sec-WebSocket-Extensions` negotiation.
pub(open) trait Extension {
  /// Short wire name or extension identifier.
  fn name(Self) -> String
  /// Whether this extension recognizes a numeric frame type code.
  fn handles_frame(Self, kind : UInt64) -> Bool
  /// Decode an extension frame payload, returning optional normalized bytes.
  fn decode_frame(Self, kind : UInt64, payload : BytesView) -> Bytes? raise Fault
  /// Negotiate a WebSocket extension offer string; return accepted token or `None`.
  fn negotiate_ws(Self, offer : StringView) -> String?
}

///|
/// Registry holding user-provided extensions in registration order.
pub struct Registry {
  items : Array[&Extension]
}

///|
pub fn Registry::new() -> Registry {
  { items: [], }
}

///|
pub fn Registry::register(self : Registry, ext : &Extension) -> Unit {
  self.items.push(ext)
}

///|
pub fn Registry::length(self : Registry) -> Int32 {
  self.items.length()
}

///|
/// Dispatch an unknown frame type to the first extension claiming it.
pub fn Registry::decode_frame(
  self : Registry,
  kind : UInt64,
  payload : BytesView,
) -> Bytes? raise Fault {
  for ext in self.items {
    if ext.handles_frame(kind) {
      return ext.decode_frame(kind, payload)
    }
  }
  None
}

///|
/// Ask registered extensions in order whether any accepts a WebSocket offer.
pub fn Registry::negotiate_ws(self : Registry, offer : StringView) -> String? {
  for ext in self.items {
    match ext.negotiate_ws(offer) {
      Some(answer) => return Some(answer)
      None => ()
    }
  }
  None
}
