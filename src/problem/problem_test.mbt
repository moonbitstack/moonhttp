// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "problem json roundtrip preserves extensions" {
  let ext : Map[String, @json.Json] = Map([])
  ext["balance"] = @json.Json::number(30.0)
  ext["trace_id"] = @json.Json::string("abc-123")
  let p = @problem.Problem::new(
    kind="https://example.com/probs/out-of-credit",
    status=403,
    title="You do not have enough credit.",
    detail="Balance is 30, cost is 50.",
    instance="/account/12345/msgs/abc",
    extensions=ext,
  )
  let wire = p.encode()
  let got = @problem.Problem::decode(wire[:])
  assert_eq(got, p)
}

///|
test "problem from error class maps standard statuses" {
  let r = @problem.Problem::from_error_class(@moonward.ErrorClass::Refused)
  let e = @problem.Problem::from_error_class(@moonward.ErrorClass::Exceeded)
  assert_eq(r.status, Some(@moonward.ErrorClass::Refused.http_status()))
  assert_eq(e.status, Some(@moonward.ErrorClass::Exceeded.http_status()))
  assert_eq(r.kind, "about:blank")
}
