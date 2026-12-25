// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Streaming UTF-8 encoder for Server-Sent Events frames (WHATWG HTML §9.2).
///
/// Tracks `space` formatting once for the entire response stream and emits ready-to-send
/// UTF-8 byte chunks for individual events, comments, and retry directives so servers can
/// flush each frame incrementally without rebuilding headers or re-encoding buffers.
pub struct Encoder {
  space : Bool
}

///|
/// Create a streaming SSE encoder. When `space` is `true` (default), one space is written
/// after each field colon (`data: ...`), matching standard `EventSource` servers.
pub fn Encoder::new(space~ : Bool = true) -> Encoder {
  { space, }
}

///|
/// Encode a complete `Event` frame as UTF-8 bytes ending with a blank line.
pub fn Encoder::event(self : Encoder, ev : Event) -> Bytes {
  @utf8.encode(ev.encode(space=self.space)[:])
}

///|
/// Encode a data event frame with optional `kind` (`event:`) and `id` (`id:`) as UTF-8 bytes.
pub fn Encoder::data(
  self : Encoder,
  payload : StringView,
  kind? : String,
  id? : String,
) -> Bytes {
  self.event(Event::new(data=payload.to_owned(), kind?, id?))
}

///|
/// Encode a comment-only keepalive frame (`: <text>\n\n`) as UTF-8 bytes.
pub fn Encoder::comment(self : Encoder, text : StringView) -> Bytes {
  self.event(Event::ping(comment=text.to_owned()))
}

///|
/// Encode a reconnection-time directive (`retry: <ms>\n\n`) as UTF-8 bytes.
pub fn Encoder::retry(self : Encoder, ms : Int32) -> Bytes {
  self.event(Event::new(retry=ms))
}
