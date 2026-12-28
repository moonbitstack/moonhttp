// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 9211 `Cache-Status` forward reason token values.
#derive(Eq, Debug)
pub(all) enum FwdReason {
  Bypass
  Method
  UriMiss
  VaryMiss
  Miss
  Request
  Stale
  Partial
  Other(String)
}

///|
pub extend FwdReason with Eq::{equal, not_equal}

///|
pub extend FwdReason with Debug::{to_repr}

///|
fn FwdReason::token(self : FwdReason) -> String {
  match self {
    Bypass => "bypass"
    Method => "method"
    UriMiss => "uri-miss"
    VaryMiss => "vary-miss"
    Miss => "miss"
    Request => "request"
    Stale => "stale"
    Partial => "partial"
    Other(s) => s
  }
}

///|
fn FwdReason::parse(token : String) -> FwdReason {
  match token {
    "bypass" => Bypass
    "method" => Method
    "uri-miss" => UriMiss
    "vary-miss" => VaryMiss
    "miss" => Miss
    "request" => Request
    "stale" => Stale
    "partial" => Partial
    other => Other(other)
  }
}

///|
/// One cache hop entry inside an RFC 9211 `Cache-Status` header list.
#derive(Eq, Debug)
pub(all) struct CacheStatus {
  cache : String
  hit : Bool?
  fwd : FwdReason?
  ttl : Int64?
  key : String?
  detail : String?
  stored : Bool?
}

///|
pub extend CacheStatus with Eq::{equal, not_equal}

///|
pub extend CacheStatus with Debug::{to_repr}

///|
pub fn CacheStatus::new(
  cache : String,
  hit? : Bool,
  fwd? : FwdReason,
  ttl? : Int64,
  key? : String,
  detail? : String,
  stored? : Bool,
) -> CacheStatus {
  { cache, hit, fwd, ttl, key, detail, stored, }
}

///|
/// Encode a list of `CacheStatus` entries as canonical RFC 9211 header text.
pub fn encode_cache_status(entries : ArrayView[CacheStatus]) -> String {
  let items : Array[@sfv.Member] = []
  for e in entries {
    let params = @sfv.Params::empty()
    match e.hit {
      Some(b) => params.set("hit", @sfv.BareItem::Bool(b))
      None => ()
    }
    match e.fwd {
      Some(r) => params.set("fwd", @sfv.BareItem::Token(r.token()))
      None => ()
    }
    match e.ttl {
      Some(t) => params.set("ttl", @sfv.BareItem::Int(t))
      None => ()
    }
    match e.key {
      Some(k) => params.set("key", @sfv.BareItem::Str(k))
      None => ()
    }
    match e.detail {
      Some(d) => params.set("detail", @sfv.BareItem::Str(d))
      None => ()
    }
    match e.stored {
      Some(s) => params.set("stored", @sfv.BareItem::Bool(s))
      None => ()
    }
    items.push(
      @sfv.Member::Item(@sfv.SfvItem::of(@sfv.BareItem::Str(e.cache), params~)),
    )
  }
  @sfv.serialize_list({ items, })
}

///|
/// Parse an RFC 9211 `Cache-Status` header list.
pub fn parse_cache_status(header : StringView) -> Array[CacheStatus] {
  let out : Array[CacheStatus] = []
  let list = @sfv.parse_list(header) catch { _ => return out }
  for item_m in list.items {
    match item_m {
      @sfv.Item(item) => {
        let name = match item.value {
          @sfv.Str(s) | @sfv.Token(s) => s
          _ => continue
        }
        let hit = match item.params.get("hit") {
          Some(@sfv.Bool(b)) => Some(b)
          _ => None
        }
        let fwd = match item.params.get("fwd") {
          Some(@sfv.Token(t)) => Some(FwdReason::parse(t))
          _ => None
        }
        let ttl = match item.params.get("ttl") {
          Some(@sfv.Int(n)) => Some(n)
          _ => None
        }
        let key = match item.params.get("key") {
          Some(@sfv.Str(s)) => Some(s)
          _ => None
        }
        let detail = match item.params.get("detail") {
          Some(@sfv.Str(s)) => Some(s)
          _ => None
        }
        let stored = match item.params.get("stored") {
          Some(@sfv.Bool(b)) => Some(b)
          _ => None
        }
        out.push({ cache: name, hit, fwd, ttl, key, detail, stored, })
      }
      _ => ()
    }
  }
  out
}
