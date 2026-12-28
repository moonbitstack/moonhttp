// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "capsule roundtrip and incremental decode" {
  let caps : Array[@webtrans.Capsule] = [
    @webtrans.Capsule::Datagram(b"ping"),
    @webtrans.Capsule::DrainSession,
    @webtrans.Capsule::WtMaxData(65536UL),
    @webtrans.Capsule::WtMaxStreams(bidi=true, limit=128UL),
    @webtrans.Capsule::CloseSession(code=42U, reason="bye"),
  ]
  let sess = @webtrans.WebTransportSession::new(
    4UL,
    transport=@webtrans.Http2Capsule,
  )
  let got : Array[@webtrans.Capsule] = []
  for c in caps {
    let wire = c.encode()
    // Split every capsule at byte 1 to verify incremental framing.
    let a = sess.feed_capsules(wire[:1])
    let b = sess.feed_capsules(wire[1:])
    for x in a {
      got.push(x)
    }
    for x in b {
      got.push(x)
    }
  }
  assert_eq(got, caps)
  assert_eq(sess.take_datagrams(), [b"ping"])
  assert_eq(
    sess.state(),
    @webtrans.SessionState::Closed(code=42U, reason="bye"),
  )
}

///|
test "http3 quarter stream id datagram roundtrip" {
  let sess = @webtrans.WebTransportSession::new(8UL, transport=@webtrans.Http3)
  let wire = sess.encode_datagram(b"hello")
  assert_eq(sess.feed_datagram(wire[:]), Some(b"hello"))
  let other = @webtrans.encode_datagram(12UL, b"nope")
  assert_eq(sess.feed_datagram(other[:]), None)
}
