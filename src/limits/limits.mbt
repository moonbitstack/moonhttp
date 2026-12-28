// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Unified protocol resource and flood-defense ceilings resolved through
/// `@moonknob.Merge` (`Preset < Config < Flat`).
#derive(Eq, Debug)
pub(all) struct Limits {
  /// Maximum encoded header block size in bytes.
  max_head_bytes : Int32
  /// Maximum number of header fields in one message.
  max_fields : Int32
  /// Maximum single HTTP/2 or HTTP/3 frame payload in bytes.
  max_frame_bytes : Int32
  /// Maximum concurrent open streams on a multiplexed connection.
  max_concurrent_streams : Int32
  /// Maximum accepted `RST_STREAM` frames per second (CVE-2023-44487 guard).
  rst_rate_per_sec : Int32
  /// Maximum consecutive `CONTINUATION` frames allowed per header block.
  max_continuation_frames : Int32
  /// Maximum single SSE event buffer size in bytes.
  max_sse_event_bytes : Int32
  /// Maximum expanded payload size for `permessage-deflate` in bytes.
  max_pmd_output_bytes : Int32
}

///|
pub extend Limits with Eq::{equal, not_equal}

///|
pub extend Limits with Debug::{to_repr}

///|
/// Balanced defaults matching mainstream browsers and servers.
pub fn Limits::defaults() -> Limits {
  {
    max_head_bytes: 65536,
    max_fields: 200,
    max_frame_bytes: 16384,
    max_concurrent_streams: 100,
    rst_rate_per_sec: 100,
    max_continuation_frames: 16,
    max_sse_event_bytes: 1048576,
    max_pmd_output_bytes: 4194304,
  }
}

///|
/// Strict preset suited for untrusted public ingress edges.
pub fn Limits::strict() -> Limits {
  {
    max_head_bytes: 16384,
    max_fields: 100,
    max_frame_bytes: 16384,
    max_concurrent_streams: 64,
    rst_rate_per_sec: 32,
    max_continuation_frames: 8,
    max_sse_event_bytes: 262144,
    max_pmd_output_bytes: 1048576,
  }
}

///|
/// Generous preset suited for internal trusted meshes.
pub fn Limits::generous() -> Limits {
  {
    max_head_bytes: 262144,
    max_fields: 1024,
    max_frame_bytes: 16777215,
    max_concurrent_streams: 1000,
    rst_rate_per_sec: 1000,
    max_continuation_frames: 64,
    max_sse_event_bytes: 16777216,
    max_pmd_output_bytes: 67108864,
  }
}

///|
pub impl @moonknob.Mergeable for Limits with fn merge_into(
  self,
  over,
  m,
  prefix,
) {
  let d = Limits::defaults()
  let opt = fn(
    name : String,
    base_v : Int32,
    over_v : Int32,
    def_v : Int32,
  ) -> Int32 {
    let over_opt : Int32? = if over_v == def_v { None } else { Some(over_v) }
    m.pick(@moonknob.Merge::scoped_name(prefix, name), base_v, over_opt)
  }
  {
    max_head_bytes: opt(
      "max_head_bytes",
      self.max_head_bytes,
      over.max_head_bytes,
      d.max_head_bytes,
    ),
    max_fields: opt(
      "max_fields",
      self.max_fields,
      over.max_fields,
      d.max_fields,
    ),
    max_frame_bytes: opt(
      "max_frame_bytes",
      self.max_frame_bytes,
      over.max_frame_bytes,
      d.max_frame_bytes,
    ),
    max_concurrent_streams: opt(
      "max_concurrent_streams",
      self.max_concurrent_streams,
      over.max_concurrent_streams,
      d.max_concurrent_streams,
    ),
    rst_rate_per_sec: opt(
      "rst_rate_per_sec",
      self.rst_rate_per_sec,
      over.rst_rate_per_sec,
      d.rst_rate_per_sec,
    ),
    max_continuation_frames: opt(
      "max_continuation_frames",
      self.max_continuation_frames,
      over.max_continuation_frames,
      d.max_continuation_frames,
    ),
    max_sse_event_bytes: opt(
      "max_sse_event_bytes",
      self.max_sse_event_bytes,
      over.max_sse_event_bytes,
      d.max_sse_event_bytes,
    ),
    max_pmd_output_bytes: opt(
      "max_pmd_output_bytes",
      self.max_pmd_output_bytes,
      over.max_pmd_output_bytes,
      d.max_pmd_output_bytes,
    ),
  }
}

///|
/// Resolve `Preset < Config < Flat` using `@moonknob.Merge`.
pub fn Limits::resolve(
  preset? : Limits,
  config? : Limits,
  max_head_bytes? : Int32,
  max_fields? : Int32,
  max_frame_bytes? : Int32,
  max_concurrent_streams? : Int32,
  rst_rate_per_sec? : Int32,
  max_continuation_frames? : Int32,
  max_sse_event_bytes? : Int32,
  max_pmd_output_bytes? : Int32,
  wins~ : @moonknob.Wins = @moonknob.Wins::Extra,
) -> Limits {
  let m = @moonknob.Merge::new(wins)
  let base = match preset {
    Some(p) => p
    None => Limits::defaults()
  }
  let merged = match config {
    Some(c) => m.combine(base, c)
    None => base
  }
  {
    max_head_bytes: m.pick(
      "max_head_bytes",
      merged.max_head_bytes,
      max_head_bytes,
    ),
    max_fields: m.pick("max_fields", merged.max_fields, max_fields),
    max_frame_bytes: m.pick(
      "max_frame_bytes",
      merged.max_frame_bytes,
      max_frame_bytes,
    ),
    max_concurrent_streams: m.pick(
      "max_concurrent_streams",
      merged.max_concurrent_streams,
      max_concurrent_streams,
    ),
    rst_rate_per_sec: m.pick(
      "rst_rate_per_sec",
      merged.rst_rate_per_sec,
      rst_rate_per_sec,
    ),
    max_continuation_frames: m.pick(
      "max_continuation_frames",
      merged.max_continuation_frames,
      max_continuation_frames,
    ),
    max_sse_event_bytes: m.pick(
      "max_sse_event_bytes",
      merged.max_sse_event_bytes,
      max_sse_event_bytes,
    ),
    max_pmd_output_bytes: m.pick(
      "max_pmd_output_bytes",
      merged.max_pmd_output_bytes,
      max_pmd_output_bytes,
    ),
  }
}

///|
/// Monotonically deduct `cost` from a remaining budget `budget`, returning the
/// updated balance or raising `Fault::Exceeded`.
pub fn spend(
  budget : Int32,
  cost : Int32,
  what~ : String = "budget",
) -> Int32 raise Fault {
  if cost < 0 {
    raise Refused("negative cost for " + what)
  }
  if cost > budget {
    raise Exceeded(what~, limit=budget, got=cost)
  }
  budget - cost
}

///|
/// Shared classified protocol fault type for limit and extension hooks.
#derive(Eq, Debug)
pub(all) suberror Fault {
  Refused(String)
  Exceeded(what~ : String, limit~ : Int32, got~ : Int32)
}

///|
pub extend Fault with Eq::{equal, not_equal}

///|
pub extend Fault with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Fault with fn error_class(self) {
  match self {
    Refused(_) => @moonward.ErrorClass::Refused
    Exceeded(..) => @moonward.ErrorClass::Exceeded
  }
}
