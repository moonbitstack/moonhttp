// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Verdict returned by the HTTP/2 flood guard on each incoming control or
/// continuation event.
#derive(Eq, Debug)
pub(all) enum GuardAction {
  Allow
  /// Emit `GOAWAY(ENHANCE_YOUR_CALM)` and close the connection.
  EnhanceYourCalm(String)
}

///|
pub extend GuardAction with Eq::{equal, not_equal}

///|
pub extend GuardAction with Debug::{to_repr}

///|
/// Deterministic HTTP/2 flood guard protecting against:
/// - CVE-2023-44487 Rapid-Reset (`RST_STREAM` rate limit)
/// - `CONTINUATION` frame chain flooding (CVE-2024-27316 family)
/// - `PING` flood and empty `DATA` frame amplification
///
/// All time comparisons use caller-supplied monotonic milliseconds (no clock I/O).
pub struct FloodGuard {
  max_rst_per_sec : Int32
  max_continuations : Int32
  max_pings_per_sec : Int32
  max_empty_data : Int32
  mut window_start_ms : Int64
  mut rst_count : Int32
  mut ping_count : Int32
  mut continuation_run : Int32
  mut empty_data_run : Int32
}

///|
pub fn FloodGuard::new(
  limits? : @limits.Limits,
  max_pings_per_sec~ : Int32 = 100,
  max_empty_data~ : Int32 = 64,
) -> FloodGuard {
  let lim = match limits {
    Some(l) => l
    None => @limits.Limits::defaults()
  }
  {
    max_rst_per_sec: lim.rst_rate_per_sec,
    max_continuations: lim.max_continuation_frames,
    max_pings_per_sec,
    max_empty_data,
    window_start_ms: 0L,
    rst_count: 0,
    ping_count: 0,
    continuation_run: 0,
    empty_data_run: 0,
  }
}

///|
fn FloodGuard::roll_window(self : FloodGuard, now_ms : Int64) -> Unit {
  if self.window_start_ms == 0L || now_ms - self.window_start_ms >= 1000L {
    self.window_start_ms = now_ms
    self.rst_count = 0
    self.ping_count = 0
  }
}

///|
/// Account for an incoming `RST_STREAM` frame at monotonic time `now_ms`.
pub fn FloodGuard::on_rst(self : FloodGuard, now_ms : Int64) -> GuardAction {
  self.roll_window(now_ms)
  self.rst_count += 1
  if self.rst_count > self.max_rst_per_sec {
    EnhanceYourCalm("rapid-reset RST_STREAM flood")
  } else {
    Allow
  }
}

///|
/// Account for an incoming `PING` frame (non-ACK) at monotonic time `now_ms`.
pub fn FloodGuard::on_ping(self : FloodGuard, now_ms : Int64) -> GuardAction {
  self.roll_window(now_ms)
  self.ping_count += 1
  if self.ping_count > self.max_pings_per_sec {
    EnhanceYourCalm("PING flood")
  } else {
    Allow
  }
}

///|
/// Account for a `CONTINUATION` frame; call `on_end_headers()` when `END_HEADERS` arrives.
pub fn FloodGuard::on_continuation(self : FloodGuard) -> GuardAction {
  self.continuation_run += 1
  if self.continuation_run > self.max_continuations {
    EnhanceYourCalm("CONTINUATION flood")
  } else {
    Allow
  }
}

///|
pub fn FloodGuard::on_end_headers(self : FloodGuard) -> Unit {
  self.continuation_run = 0
}

///|
/// Account for a `DATA` frame payload length (guards zero-length amplification).
pub fn FloodGuard::on_data(self : FloodGuard, len : Int32) -> GuardAction {
  if len == 0 {
    self.empty_data_run += 1
    if self.empty_data_run > self.max_empty_data {
      EnhanceYourCalm("empty DATA flood")
    } else {
      Allow
    }
  } else {
    self.empty_data_run = 0
    Allow
  }
}
