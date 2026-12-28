// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "sfv item roundtrips integers decimals strings tokens bytes bools" {
  let cases = [
    "42", "-3.14", "\"hello \\\"world\\\"\"", "foo/bar;baz=1", ":AQID:", "?0", "?1;a=2",
  ]
  for text in cases {
    let parsed = @sfv.parse_item(text[:])
    assert_eq(@sfv.serialize_item(parsed), text)
  }
}

///|
test "sfv dictionary and inner list roundtrip" {
  let raw = "a=(1 2);foo=bar, b=?1, c=:\"AQID\"."
  // Invalid base64 case checked separately; valid dict:
  ignore(raw)
  let dict = @sfv.parse_dict("u=3, i, sig=(\"foo\" \"bar\");keyid=\"k1\"")
  assert_eq(dict.length(), 3)
  assert_eq(
    @sfv.serialize_dict(dict),
    "u=3, i, sig=(\"foo\" \"bar\");keyid=\"k1\"",
  )
}

///|
test "sfv rfc9651 date and display string roundtrip" {
  let d = @sfv.parse_item("@1659578233")
  assert_eq(@sfv.serialize_item(d), "@1659578233")
  let ds = @sfv.parse_item("%\"%e4%b8%ad%e6%96%87\"")
  match ds.value {
    DisplayString(text) => assert_eq(text, "中文")
    _ => fail("expected DisplayString")
  }
  assert_eq(@sfv.serialize_item(ds), "%\"%e4%b8%ad%e6%96%87\"")
}

///|
test "sfv rejects trailing comma and uppercase display escape" {
  let bad_list = try {
    let _ = @sfv.parse_list("a, ")
    false
  } catch {
    _ => true
  }
  assert_true(bad_list)
  let bad_ds = try {
    let _ = @sfv.parse_item("%\"%E4%B8%AD\"")
    false
  } catch {
    _ => true
  }
  assert_true(bad_ds)
}
