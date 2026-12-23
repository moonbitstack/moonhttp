///|
test "moonhttp formal laws" {
  assert_eq(@laws.clamp_status_code(50), 100)
  assert_eq(@laws.clamp_status_code(900), 599)
  assert_eq(@laws.clamp_status_code(200), 200)
  assert_eq(@laws.remaining_window_bytes(1024, 65535), 64511)
  assert_true(@laws.valid_stream_id(1))
}
