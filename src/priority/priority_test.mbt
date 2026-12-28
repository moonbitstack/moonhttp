// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "priority parse encode and wire updates" {
  let p = @priority.ExtPriority::parse("u=1, i")
  assert_eq(p.urgency, 1)
  assert_true(p.incremental)
  assert_eq(p.encode(), "u=1, i")
  let h2 = @priority.encode_h2_update(3, p)
  let (sid2, p2) = @priority.decode_h2_update(h2[:])
  assert_eq(sid2, 3)
  assert_eq(p2, p)
  let h3 = @priority.encode_h3_update(4UL, p)
  let (sid3, p3) = @priority.decode_h3_update(h3[:])
  assert_eq(sid3, 4UL)
  assert_eq(p3, p)
}

///|
test "priority scheduler preempts by urgency and interleaves incremental" {
  let sched = @priority.PriorityScheduler::new(quantum=512)
  sched.set_priority(
    1UL,
    @priority.ExtPriority::new(urgency=5, incremental=false),
  )
  sched.set_priority(
    2UL,
    @priority.ExtPriority::new(urgency=1, incremental=true),
  )
  sched.set_priority(
    3UL,
    @priority.ExtPriority::new(urgency=1, incremental=true),
  )
  sched.set_priority(
    4UL,
    @priority.ExtPriority::new(urgency=0, incremental=false),
  )
  assert_eq(sched.next(), Some((4UL, 512)))
  sched.remove(4UL)
  assert_eq(sched.next(), Some((2UL, 512)))
  assert_eq(sched.next(), Some((3UL, 512)))
  assert_eq(sched.next(), Some((2UL, 512)))
}
