// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Errors raised while parsing or serializing RFC 8941 / RFC 9651 Structured
/// Field Values.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Syntax(at~ : Int32, what~ : String)
  Range(String)
  Overflow(String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Syntax(..) | Range(_) | Overflow(_) => @moonward.ErrorClass::Refused
  }
}

///|
/// A bare item as defined by RFC 9651 §3.3.
#derive(Eq, Debug)
pub(all) enum BareItem {
  Int(Int64)
  /// Fixed-point decimal stored as `value = scaled / 1000` (3 fractional digits).
  Decimal(Int64)
  Str(String)
  Token(String)
  Bytes(Bytes)
  Bool(Bool)
  /// Unix timestamp in seconds (`@` prefix, RFC 9651 §3.3.7).
  Date(@moondate.Moment)
  /// RFC 9651 §3.3.8 Unicode Display String (`%"..."`).
  DisplayString(String)
}

///|
pub extend BareItem with Eq::{equal, not_equal}

///|
pub extend BareItem with Debug::{to_repr}

///|
/// Ordered key/value parameters attached to an item or inner list.
#derive(Eq, Debug)
pub(all) struct Params {
  items : Array[(String, BareItem)]
}

///|
pub extend Params with Eq::{equal, not_equal}

///|
pub extend Params with Debug::{to_repr}

///|
pub fn Params::empty() -> Params {
  { items: [], }
}

///|
pub fn Params::get(self : Params, key : String) -> BareItem? {
  for pair in self.items {
    if pair.0 == key {
      return Some(pair.1)
    }
  }
  None
}

///|
pub fn Params::set(self : Params, key : String, value : BareItem) -> Unit {
  for i in 0..<self.items.length() {
    if self.items[i].0 == key {
      self.items[i] = (key, value)
      return
    }
  }
  self.items.push((key, value))
}

///|
pub fn Params::length(self : Params) -> Int32 {
  self.items.length()
}

///|
/// A single structured item with its parameters.
#derive(Eq, Debug)
pub(all) struct SfvItem {
  value : BareItem
  params : Params
}

///|
pub extend SfvItem with Eq::{equal, not_equal}

///|
pub extend SfvItem with Debug::{to_repr}

///|
pub fn SfvItem::of(value : BareItem, params? : Params) -> SfvItem {
  {
    value,
    params: match params {
      Some(p) => p
      None => Params::empty()
    },
  }
}

///|
/// A parenthesized inner list of items with outer parameters.
#derive(Eq, Debug)
pub(all) struct InnerList {
  items : Array[SfvItem]
  params : Params
}

///|
pub extend InnerList with Eq::{equal, not_equal}

///|
pub extend InnerList with Debug::{to_repr}

///|
/// A member of a structured list or dictionary value.
#derive(Eq, Debug)
pub(all) enum Member {
  Item(SfvItem)
  Inner(InnerList)
}

///|
pub extend Member with Eq::{equal, not_equal}

///|
pub extend Member with Debug::{to_repr}

///|
/// A top-level RFC 9651 List.
#derive(Eq, Debug)
pub(all) struct SfvList {
  items : Array[Member]
}

///|
pub extend SfvList with Eq::{equal, not_equal}

///|
pub extend SfvList with Debug::{to_repr}

///|
pub fn SfvList::length(self : SfvList) -> Int32 {
  self.items.length()
}

///|
pub fn SfvList::iter(self : SfvList) -> Iter[Member] {
  self.items.iter()
}

///|
/// A top-level RFC 9651 Dictionary (insertion-ordered).
#derive(Eq, Debug)
pub(all) struct SfvDict {
  entries : Array[(String, Member)]
}

///|
pub extend SfvDict with Eq::{equal, not_equal}

///|
pub extend SfvDict with Debug::{to_repr}

///|
pub fn SfvDict::new() -> SfvDict {
  { entries: [], }
}

///|
pub fn SfvDict::length(self : SfvDict) -> Int32 {
  self.entries.length()
}

///|
pub fn SfvDict::iter(self : SfvDict) -> Iter[(String, Member)] {
  self.entries.iter()
}

///|
#alias("_[_]")
pub fn SfvDict::get(self : SfvDict, key : String) -> Member? {
  for pair in self.entries {
    if pair.0 == key {
      return Some(pair.1)
    }
  }
  None
}

///|
pub fn SfvDict::set(self : SfvDict, key : String, entry : Member) -> Unit {
  for i in 0..<self.entries.length() {
    if self.entries[i].0 == key {
      self.entries[i] = (key, entry)
      return
    }
  }
  self.entries.push((key, entry))
}

///|
/// Convert a `Decimal` bare item to `Double` for convenience.
pub fn decimal_to_double(scaled : Int64) -> Double {
  scaled.to_double() / 1000.0
}

///|
/// Minimum/maximum integer values allowed by RFC 9651 §3.3.1.
pub let min_int : Int64 = -999999999999999L

///|
pub let max_int : Int64 = 999999999999999L
