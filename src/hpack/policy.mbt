// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 7541 §7.1 indexing policy protecting sensitive credentials against
/// compression side-channel attacks (CRIME / BREACH).
#derive(Eq, Debug)
pub(all) enum IndexingPolicy {
  /// Insert into the dynamic table (default for ordinary headers).
  Indexed
  /// Emit as literal without indexing (one-off dynamic values).
  WithoutIndexing
  /// Emit as literal **never indexed** so intermediaries must preserve protection.
  NeverIndexed
}

///|
pub extend IndexingPolicy with Eq::{equal, not_equal}

///|
pub extend IndexingPolicy with Debug::{to_repr}

///|
/// Return the default RFC 7541 indexing policy for a header name.
///
/// Sensitive credential headers (`authorization`, `proxy-authorization`,
/// `cookie`, `set-cookie`) are always classified as `NeverIndexed`.
pub fn indexing_policy(name : BytesView) -> IndexingPolicy {
  if is_sensitive_name(name) {
    NeverIndexed
  } else {
    Indexed
  }
}

///|
/// Check whether a header name carries sensitive credentials (ASCII case-insensitive).
pub fn is_sensitive_name(name : BytesView) -> Bool {
  eq_ascii_ci(name, b"authorization") ||
  eq_ascii_ci(name, b"proxy-authorization") ||
  eq_ascii_ci(name, b"cookie") ||
  eq_ascii_ci(name, b"set-cookie")
}

///|
fn eq_ascii_ci(a : BytesView, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i in 0..<a.length() {
    let mut x = a[i].to_int()
    if x >= 0x41 && x <= 0x5a {
      x += 32
    }
    if x != b[i].to_int() {
      return false
    }
  }
  true
}
