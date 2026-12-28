// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Theorem 1: Clamp an HTTP status code to `[100, 599]`.
pub fn clamp_status_code(
  code : Int32,
) -> Int32 where {
  proof_ensure: r => valid_status_code(r),
} {
  if code < 100 {
    100
  } else if code > 599 {
    599
  } else {
    code
  }
}

///|
/// Theorem 2: Remaining HTTP/2 flow-control window is non-negative and exact.
pub fn remaining_window_bytes(
  used : Int32,
  window : Int32,
) -> Int32 where {
  proof_require: used >= 0 && window >= 0 && used <= window,
  proof_ensure: r => r >= 0 && used + r == window,
} {
  window - used
}

///|
/// Theorem 3: HTTP/2 stream identifier lies in 31-bit non-negative range.
pub fn valid_stream_id(
  id : Int32,
) -> Bool where {
  proof_require: id >= 0 && id <= 2147483647,
  proof_ensure: r => r,
} {
  id >= 0 && id <= 2147483647
}

///|
/// Theorem 4: Adding a flow-control `WINDOW_UPDATE` increment stays within
/// `[0, 2^31 - 1]` without overflow.
pub fn add_window_safe(
  window : Int32,
  delta : Int32,
) -> Int32 where {
  proof_require: valid_window(window) && delta >= 1 && delta <= 2147483647,
  proof_ensure: r => r >= 0 && r <= 2147483647,
} {
  if delta > 2147483647 - window {
    window
  } else {
    window + delta
  }
}

///|
/// Theorem 5: HTTP/1.1 `Content-Length` and `Transfer-Encoding` smuggling
/// mutual-exclusion law.
pub fn allow_body_framing(
  has_cl : Bool,
  has_te : Bool,
) -> Bool where {
  proof_ensure: r => !(r && has_cl && has_te),
} {
  !(has_cl && has_te)
}

///|
/// Theorem 6: RFC 9218 extensible priority urgency clamped to `[0, 7]`.
pub fn clamp_urgency(
  u : Int32,
) -> Int32 where {
  proof_ensure: r => valid_urgency(r),
} {
  if u < 0 {
    0
  } else if u > 7 {
    7
  } else {
    u
  }
}

///|
/// Theorem 7: QPACK Required Insert Count modular encode preserves `[0, 2*max]`.
pub fn qpack_ric_wire(
  ric : Int32,
  max_entries : Int32,
) -> Int32 where {
  proof_require: max_entries > 0 &&
  max_entries <= 1000000 &&
  ric >= 0 &&
  ric <= 2 * max_entries,
  proof_ensure: r => r >= 0 && r <= 2 * max_entries,
} {
  if ric == 0 {
    0
  } else {
    ric % (2 * max_entries) + 1
  }
}

///|
/// Theorem 8: Range merge covered length is never negative when `start <= stop`.
pub fn range_span(
  start : Int32,
  stop : Int32,
) -> Int32 where {
  proof_require: start >= 0 && stop >= start && stop <= 2147483647,
  proof_ensure: r => r >= 0 && start + r == stop,
} {
  stop - start
}

///|
/// Theorem 9: Rapid-Reset token bucket never exceeds `burst` capacity.
pub fn refill_tokens(
  current : Int32,
  added : Int32,
  burst : Int32,
) -> Int32 where {
  proof_require: current >= 0 &&
  added >= 0 &&
  burst >= 0 &&
  current <= burst &&
  added <= 2147483647 - current,
  proof_ensure: r => r >= 0 && r <= burst,
} {
  let sum = current + added
  if sum > burst {
    burst
  } else {
    sum
  }
}

///|
/// Theorem 10: `@moonknob` budget spend is monotonically non-increasing.
pub fn spend_budget(
  budget : Int32,
  cost : Int32,
) -> Int32 where {
  proof_require: budget >= 0 && cost >= 0 && cost <= budget,
  proof_ensure: r => r >= 0 && r <= budget && r + cost == budget,
} {
  budget - cost
}
