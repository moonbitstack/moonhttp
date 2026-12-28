// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 6265bis maximum cookie lifetime: 400 days in seconds.
pub let max_age_cap_secs : Int64 = 34560000L

///|
/// Errors raised by RFC 6265bis security prefix and attribute validation.
#derive(Eq, Debug)
pub(all) suberror PrefixError {
  ControlChar(String)
  InsecurePrefix(String)
  HostPrefixDomain(String)
  HostPrefixPath(String)
  PartitionedNotSecure(String)
}

///|
pub extend PrefixError with Eq::{equal, not_equal}

///|
pub extend PrefixError with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for PrefixError with fn error_class(self) {
  match self {
    ControlChar(_)
    | InsecurePrefix(_)
    | HostPrefixDomain(_)
    | HostPrefixPath(_)
    | PartitionedNotSecure(_) => @moonward.ErrorClass::Refused
  }
}

///|
/// Clamp a `Max-Age` attribute value (seconds) to the RFC 6265bis 400-day cap.
pub fn clamp_max_age(seconds : Int64) -> Int64 {
  if seconds > max_age_cap_secs {
    max_age_cap_secs
  } else {
    seconds
  }
}

///|
/// Reject ASCII control characters (0x00–0x1F, 0x7F) inside cookie names or values.
pub fn check_no_ctl(
  text : StringView,
  label~ : String = "cookie",
) -> Unit raise PrefixError {
  for ch in text {
    let cp = ch.to_int()
    if cp <= 0x1f || cp == 0x7f {
      raise ControlChar(label)
    }
  }
}

///|
/// Validate RFC 6265bis `__Secure-`, `__Host-`, and CHIPS `Partitioned` invariants.
pub fn validate_bis(
  name : String,
  value : String,
  secure~ : Bool = false,
  domain? : String,
  path? : String,
  partitioned~ : Bool = false,
) -> Unit raise PrefixError {
  check_no_ctl(name[:], label="name")
  check_no_ctl(value[:], label="value")
  if name.has_prefix("__Secure-") && !secure {
    raise InsecurePrefix(name)
  }
  if name.has_prefix("__Host-") {
    if !secure {
      raise InsecurePrefix(name)
    }
    match domain {
      Some(d) => if d.length() > 0 { raise HostPrefixDomain(name) }
      None => ()
    }
    match path {
      Some(p) => if p != "/" { raise HostPrefixPath(name) }
      None => raise HostPrefixPath(name)
    }
  }
  if partitioned && !secure {
    raise PartitionedNotSecure(name)
  }
}
