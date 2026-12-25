// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "Encoder round-trips multi-byte UTF-8 and multiline events across arbitrary byte splits" {
  let enc = @sse.Encoder::new()
  let stream = Buffer()
  stream.write_bytesview(enc.comment("keepalive-中文"))
  stream.write_bytesview(enc.retry(2500))
  stream.write_bytesview(
    enc.data("第一行\n第二行 🚀", kind="update", id="ev-1"),
  )
  stream.write_bytesview(
    enc.event(@sse.Event::new(data="plain payload", id="ev-2")),
  )
  let wire = stream.to_bytes()
  for step in [1, 2, 3, 5, 7] {
    let parser = @sse.Parser::new()
    let got : Array[@sse.Event] = []
    let mut at = 0
    while at < wire.length() {
      let end = if at + step < wire.length() {
        at + step
      } else {
        wire.length()
      }
      for ev in parser.push_bytes(wire[at:end]) {
        got.push(ev)
      }
      at = end
    }
    for ev in parser.finish() {
      got.push(ev)
    }
    assert_eq(got.length(), 2)
    assert_eq(got[0].kind, Some("update"))
    assert_eq(got[0].data, "第一行\n第二行 🚀")
    assert_eq(got[0].id, Some("ev-1"))
    assert_eq(got[0].retry, Some(2500))
    assert_eq(got[1].kind, Some("message"))
    assert_eq(got[1].data, "plain payload")
    assert_eq(got[1].id, Some("ev-2"))
    assert_eq(parser.last_id(), Some("ev-2"))
    assert_eq(parser.retry(), Some(2500))
  }
}

///|
test "Encoder space=false omits colon spacing and round-trips raw frames" {
  let enc = @sse.Encoder::new(space=false)
  let raw_bytes = enc.data("compact", kind="tick", id="9")
  let text = @utf8.decode_lossy(raw_bytes[:])
  assert_eq(text, "id:9\nevent:tick\ndata:compact\n\n")
  let parser = @sse.Parser::new(raw=true)
  let evs = parser.push_bytes(raw_bytes[:])
  assert_eq(evs.length(), 1)
  assert_eq(evs[0].data, "compact")
  assert_eq(evs[0].kind, Some("tick"))
  assert_eq(evs[0].id, Some("9"))
}
