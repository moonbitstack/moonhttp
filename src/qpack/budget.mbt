// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Track QPACK blocked streams against `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204 §2.1.2).
pub struct BlockedTracker {
  limit : Int32
  waiting : Map[UInt64, UInt64]
}

///|
pub fn BlockedTracker::new(limit~ : Int32 = 0) -> BlockedTracker {
  { limit: if limit < 0 { 0 } else { limit }, waiting: Map([]), }
}

///|
/// Number of streams currently waiting on dynamic table insertions.
pub fn BlockedTracker::count(self : BlockedTracker) -> Int32 {
  self.waiting.length()
}

///|
/// Record that `stream_id` requires dynamic table insert count `required`.
///
/// Returns `false` if blocking this stream would exceed `limit`.
pub fn BlockedTracker::block(
  self : BlockedTracker,
  stream_id : UInt64,
  required : UInt64,
) -> Bool {
  if self.waiting.contains(stream_id) {
    self.waiting[stream_id] = required
    return true
  }
  if self.waiting.length() >= self.limit {
    return false
  }
  self.waiting[stream_id] = required
  true
}

///|
/// Release all streams whose required insert count is now `<= insert_count`.
pub fn BlockedTracker::unblock(
  self : BlockedTracker,
  insert_count : UInt64,
) -> Array[UInt64] {
  let ready : Array[UInt64] = []
  for sid, req in self.waiting {
    if req <= insert_count {
      ready.push(sid)
    }
  }
  for sid in ready {
    self.waiting.remove(sid)
  }
  ready
}

///|
/// Remove a cancelled stream (`STREAM_CANCELLATION`).
pub fn BlockedTracker::cancel(
  self : BlockedTracker,
  stream_id : UInt64,
) -> Unit {
  self.waiting.remove(stream_id)
}

///|
/// Whether a header name must be encoded with QPACK `NeverIndexed` (`N=1`).
pub fn never_indexed(name : BytesView) -> Bool {
  eq_ci(name, b"authorization") ||
  eq_ci(name, b"proxy-authorization") ||
  eq_ci(name, b"cookie") ||
  eq_ci(name, b"set-cookie")
}

///|
fn eq_ci(a : BytesView, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i in 0..<a.length() {
    let mut x = a[i].to_int()
    if x >= 0x41 && x <= 0x5a {
      x += 32
    }
    if x != b[i].to_int() {
      return false
    }
  }
  true
}
