// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "limits resolve follows preset < config < flat precedence" {
  let cfg = {
    ..@limits.Limits::defaults(),
    max_fields: 500,
    rst_rate_per_sec: 50,
  }
  let resolved = @limits.Limits::resolve(
    preset=@limits.Limits::strict(),
    config=cfg,
    max_fields=777,
  )
  assert_eq(resolved.max_head_bytes, 16384)
  assert_eq(resolved.max_fields, 777)
  assert_eq(resolved.rst_rate_per_sec, 50)
}

///|
test "limits spend enforces monotonic budget and error classification" {
  assert_eq(@limits.spend(100, 40), 60)
  let cls = try {
    let _ = @limits.spend(10, 11, what="frames")
    @moonward.ErrorClass::Refused
  } catch {
    e => @moonward.ErrorClassified::error_class(e)
  }
  assert_eq(cls, @moonward.ErrorClass::Exceeded)
  let bad = try {
    let _ = @limits.spend(10, -1, what="frames")
    @moonward.ErrorClass::Exceeded
  } catch {
    e => @moonward.ErrorClassified::error_class(e)
  }
  assert_eq(bad, @moonward.ErrorClass::Refused)
}

///|
struct DemoExt {}

///|
impl @limits.Extension for DemoExt with fn name(_self) {
  "x-demo"
}

///|
impl @limits.Extension for DemoExt with fn handles_frame(_self, kind) {
  kind == 0xF0UL
}

///|
impl @limits.Extension for DemoExt with fn decode_frame(_self, _kind, payload) {
  Some(payload.to_owned())
}

///|
impl @limits.Extension for DemoExt with fn negotiate_ws(_self, offer) {
  if offer == "x-demo" {
    Some("x-demo")
  } else {
    None
  }
}

///|
test "extension registry dispatches custom frame and ws offer" {
  let reg = @limits.Registry::new()
  reg.register(DemoExt::{ })
  assert_eq(reg.length(), 1)
  assert_eq(reg.decode_frame(0xF0UL, b"ok"[:]), Some(b"ok"))
  assert_eq(reg.decode_frame(0xF1UL, b"ok"[:]), None)
  assert_eq(reg.negotiate_ws("x-demo"), Some("x-demo"))
  assert_eq(reg.negotiate_ws("other"), None)
}
