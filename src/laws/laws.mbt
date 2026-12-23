///|
/// Clamp an HTTP status code to `[100, 599]`.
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
/// Compute the remaining HTTP/2 flow-control window bytes.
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
/// Verify that an HTTP/2 stream identifier is a non-negative 31-bit integer.
pub fn valid_stream_id(
  id : Int32,
) -> Bool where {
  proof_require: id >= 0 && id <= 2147483647,
  proof_ensure: r => r,
} {
  id >= 0 && id <= 2147483647
}
