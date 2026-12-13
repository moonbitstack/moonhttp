// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "Parser matches events() bit-for-bit across 1-char and 2-char splits" {
  let full = ": keepalive\n\n" +
    "data: hello\n" +
    "id: 10\n" +
    "retry: 2500\n\n" +
    "event: custom\n" +
    "data: line1\n" +
    "data: line2\n\n" +
    "id: bad\u{00}id\n" +
    "data: still-id-10\n\n"
  let expected = @sse.events(full[:])

  let p1 = @sse.Parser::new()
  let got1 : Array[@sse.Event] = []
  for i in 0..<full.length() {
    for ev in p1.push(full[i:i + 1]) {
      got1.push(ev)
    }
  }
  for ev in p1.finish() {
    got1.push(ev)
  }
  assert_eq(got1, expected)
  assert_eq(p1.last_id(), Some("10"))
  assert_eq(p1.retry(), Some(2500))

  let p_raw = @sse.Parser::new(raw=true)
  let got_raw : Array[@sse.Event] = []
  let mut idx = 0
  while idx < full.length() {
    let end = if idx + 2 < full.length() { idx + 2 } else { full.length() }
    for ev in p_raw.push(full[idx:end]) {
      got_raw.push(ev)
    }
    idx = end
  }
  assert_eq(got_raw, @sse.decode(full[:]))
}

///|
test "Parser treats split CRLF across chunks as a single newline" {
  let p = @sse.Parser::new()
  let a = p.push("data: one\r")
  assert_eq(a.length(), 0)
  // Leading \n completes the first line; it must NOT dispatch a blank line!
  let b = p.push("\ndata: two\r")
  assert_eq(b.length(), 0)
  let c = p.push("\n\r\n")
  assert_eq(c.length(), 1)
  assert_eq(c[0].data, "one\ntwo")
}

///|
test "Parser::push_bytes handles split UTF-8 CJK/emoji and BOM" {
  let raw_str = "\u{FEFF}data: 你好🌙\n\n"
  let bytes = @utf8.encode(raw_str[:])
  let p = @sse.Parser::new()
  let got : Array[@sse.Event] = []
  for i in 0..<bytes.length() {
    for ev in p.push_bytes(bytes[i:i + 1]) {
      got.push(ev)
    }
  }
  for ev in p.finish() {
    got.push(ev)
  }
  assert_eq(got.length(), 1)
  assert_eq(got[0].data, "你好🌙")

  p.reset()
  assert_eq(p.last_id(), None)
  assert_eq(p.retry(), None)
}
