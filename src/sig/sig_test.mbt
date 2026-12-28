// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
struct DemoSigner {}

///|
impl @spec.Signer for DemoSigner with fn sign(_self, msg) {
  @spec.digest(@sha2.Hasher::new(), msg)
}

///|
struct DemoVerifier {}

///|
impl @spec.Verifier for DemoVerifier with fn verify(_self, msg, sig) {
  let want = @spec.digest(@sha2.Hasher::new(), msg)
  @spec.ct_eq(want[:], sig).to_bool()
}

///|
test "content digest encode and verify with sha-256" {
  let body = b"hello world"
  let hdr = @sig.encode_digest("sha-256", @sha2.Hasher::new(), body[:])
  assert_true(
    @sig.verify_digest(hdr[:], "sha-256", @sha2.Hasher::new(), body[:]),
  )
  assert_false(
    @sig.verify_digest(hdr[:], "sha-256", @sha2.Hasher::new(), b"tampered"[:]),
  )
}

///|
test "rfc9421 signature base sign verify and expiry" {
  let msg = @sig.Message::new(
    method_="POST",
    authority="example.com",
    path="/foo",
    fields=[("Content-Type", "application/json")],
  )
  let created = @moondate.Moment::of_epoch(1618884473L)
  let expires = @moondate.Moment::of_epoch(1618884773L)
  let params = @sig.SigParams::new(
    [
      @sig.ComponentId::of("@method"),
      @sig.ComponentId::of("@authority"),
      @sig.ComponentId::of("content-type"),
    ],
    created~,
    expires~,
    keyid="test-key",
  )
  let base = @sig.signature_base(msg, params)
  assert_true(base.contains("\"@method\": POST\n"))
  assert_true(base.contains("\"content-type\": application/json\n"))
  let (_, sig_hdr) = @sig.sign_message("sig1", msg, params, DemoSigner::{ })
  assert_true(
    @sig.verify_message(
      "sig1",
      msg,
      params,
      sig_hdr[:],
      DemoVerifier::{ },
      now=@moondate.Moment::of_epoch(1618884500L),
    ),
  )
  let expired = try {
    let _ = @sig.verify_message(
      "sig1",
      msg,
      params,
      sig_hdr[:],
      DemoVerifier::{ },
      now=@moondate.Moment::of_epoch(1618884800L),
    )
    false
  } catch {
    @sig.Expired => true
    _ => false
  }
  assert_true(expired)
}
