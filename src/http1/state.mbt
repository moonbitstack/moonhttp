// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Build an RFC 8297 `103 Early Hints` informational response carrying `Link`
/// preload headers.
pub fn early_hints(links : ArrayView[String]) -> Response {
  let fields : Array[@header.Header] = []
  for link in links {
    fields.push(@header.Header::of("link", link))
  }
  {
    version: "1.1",
    status: 103,
    reason: "Early Hints",
    fields,
    body: Empty,
    keep_alive: true,
  }
}

///|
/// Resolve HTTP/1.1 head limits from unified `@limits.Limits` (`@moonknob`).
pub fn resolve_limits(
  unified? : @limits.Limits,
  max_head? : Int32,
  max_fields? : Int32,
) -> Limits {
  let u = match unified {
    Some(l) => l
    None => @limits.Limits::defaults()
  }
  let head = match max_head {
    Some(v) => v
    None => u.max_head_bytes
  }
  let fields = match max_fields {
    Some(v) => v
    None => u.max_fields
  }
  Limits::new(head~, fields~)
}
