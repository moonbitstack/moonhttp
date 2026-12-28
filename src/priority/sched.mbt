// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
priv struct Entry {
  id : UInt64
  priority : ExtPriority
  mut ready : Bool
  mut deficit : Int32
}

///|
/// Pure Sans-I/O RFC 9218 Deficit Round-Robin (DRR) stream scheduler shared by
/// HTTP/2 and HTTP/3.
///
/// Streams are served strictly in ascending urgency order (`0` before `7`).
/// Within the same urgency bucket, non-incremental streams run to completion in
/// FIFO order before incremental streams; incremental streams interleave fairly
/// via per-stream byte deficits.
pub struct PriorityScheduler {
  quantum : Int32
  priv buckets : Array[Array[Entry]]
}

///|
pub fn PriorityScheduler::new(quantum~ : Int32 = 1024) -> PriorityScheduler {
  let q = if quantum <= 0 { 1024 } else { quantum }
  let buckets : Array[Array[Entry]] = []
  for _ in 0..<8 {
    buckets.push([])
  }
  { quantum: q, buckets, }
}

///|
/// Register or update a stream's priority.
pub fn PriorityScheduler::set_priority(
  self : PriorityScheduler,
  id : UInt64,
  priority : ExtPriority,
) -> Unit {
  let mut was_ready = true
  let mut found = false
  for u in 0..<8 {
    let bucket = self.buckets[u]
    for i in 0..<bucket.length() {
      if bucket[i].id == id {
        was_ready = bucket[i].ready
        let _ = bucket.remove(i)
        found = true
        break
      }
    }
    if found {
      break
    }
  }
  self.buckets[priority.urgency].push({
    id,
    priority,
    ready: was_ready,
    deficit: 0,
  })
}

///|
/// Mark whether a stream currently has bytes ready to write.
pub fn PriorityScheduler::set_ready(
  self : PriorityScheduler,
  id : UInt64,
  ready : Bool,
) -> Unit {
  for u in 0..<8 {
    for entry in self.buckets[u] {
      if entry.id == id {
        entry.ready = ready
        return
      }
    }
  }
}

///|
/// Remove a closed stream from the scheduler.
pub fn PriorityScheduler::remove(self : PriorityScheduler, id : UInt64) -> Unit {
  for u in 0..<8 {
    let bucket = self.buckets[u]
    for i in 0..<bucket.length() {
      if bucket[i].id == id {
        let _ = bucket.remove(i)
        return
      }
    }
  }
}

///|
/// Select the next stream ID and byte allowance to transmit.
///
/// Returns `None` when no stream is marked ready.
pub fn PriorityScheduler::next(self : PriorityScheduler) -> (UInt64, Int32)? {
  for u in 0..<8 {
    let bucket = self.buckets[u]
    if bucket.length() == 0 {
      continue
    }
    // Non-incremental ready streams strictly preempt incremental peers at the
    // same urgency level (RFC 9218 §5).
    for entry in bucket {
      if entry.ready && !entry.priority.incremental {
        return Some((entry.id, self.quantum))
      }
    }
    // Incremental ready streams rotate using Deficit Round-Robin.
    for i in 0..<bucket.length() {
      let entry = bucket[i]
      if entry.ready && entry.priority.incremental {
        let allowance = entry.deficit + self.quantum
        entry.deficit = 0
        let _ = bucket.remove(i)
        bucket.push(entry)
        return Some((entry.id, allowance))
      }
    }
  }
  None
}

///|
/// Return unused byte allowance back to an incremental stream's deficit so it
/// does not lose fairness after emitting a short frame.
pub fn PriorityScheduler::credit_unused(
  self : PriorityScheduler,
  id : UInt64,
  unused : Int32,
) -> Unit {
  if unused <= 0 {
    return
  }
  for u in 0..<8 {
    for entry in self.buckets[u] {
      if entry.id == id {
        entry.deficit += unused
        return
      }
    }
  }
}
