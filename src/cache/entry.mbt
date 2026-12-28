// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// What a cache holds of a response, read off the fields that decide what may be
/// done with it (RFC 9111 §3 to §4).
///
/// A stored response is not the message; it is the fields a decision is made from,
/// which is why this type exists at all. The octets are the caller's, and this
/// package never sees them: where a cache keeps a body and how it evicts one is a
/// store, and there is no store here.
#derive(Eq, Debug)
pub(all) struct Entry {
  status : Int32
  control : Control
  /// `Date` (§6.6.1 of RFC 9110): when the origin says it generated the response.
  date : @moondate.Moment?
  /// `Age` (§5.1): how long the response had already been in caches before it
  /// arrived here.
  age : Int32?
  /// `Expires` (§5.3), the older way of saying when the response stops being fresh.
  expires : @moondate.Moment?
  /// `Last-Modified`, which is both a validator and the input to a heuristic
  /// freshness lifetime (§4.2.2).
  last_modified : @moondate.Moment?
  /// `ETag`, the validator a conditional request repeats (§8.8.3 of RFC 9110).
  etag : @conditional.Tag?
  /// The field names `Vary` nominates (§4.1), lowercased.
  vary : Array[String]
  /// Those fields' values in the request that produced the response, which is
  /// what a later request has to match.
  selects : Array[(String, String)]
  /// When the request that produced this was sent — `request_time` in §4.2.3.
  sent : @moondate.Moment
  /// When the response arrived — `response_time` in §4.2.3.
  received : @moondate.Moment
}

///|
pub extend Entry with Eq::{equal, not_equal}

///|
pub extend Entry with Debug::{to_repr}

///|
/// What a cache may do with a stored response for a request it has been given
/// (§4).
#derive(Eq, Debug)
pub(all) enum Verdict {
  /// Answer from the store, with an `Age` field (§4).
  Serve
  /// Ask the origin whether the stored response is still the one it holds, with
  /// the validators from `Entry::conditional` (§4.3.1).
  Validate
  /// The stored response cannot answer this request: fetch it, or fail it.
  Miss
}

///|
pub extend Verdict with Eq::{equal, not_equal}

///|
pub extend Verdict with Debug::{to_repr}

///|
/// The status codes §4.2.2 calls heuristically cacheable — "cacheable by default"
/// in the older specs — with the meaning RFC 9110 §15.1 gives each.
///
/// They are the ones an origin is assumed to have meant as reusable when it said
/// nothing: a 200 or a 404, not a 302 that might have been meant as temporary
/// routing.
pub fn heuristically_cacheable(status : Int32) -> Bool {
  match status {
    200 | 203 | 204 | 206 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501 =>
      true
    _ => false
  }
}

///|
/// Read the fields that decide what may be done with a response.
///
/// `request` is the header list that produced it, which `Vary` makes part of the
/// stored state: what a later request must match is what this one sent in the
/// fields the response nominated (§4.1).
pub fn Entry::read(
  status~ : Int32,
  headers~ : ArrayView[(String, String)],
  request~ : ArrayView[(String, String)],
  sent~ : @moondate.Moment,
  received~ : @moondate.Moment,
) -> Entry {
  let control = Control::of(headers)
  let vary = match find(headers, "vary") {
    Some(value) => names(value)
    None => []
  }
  let selects : Array[(String, String)] = []
  for name in vary {
    selects.push((name, find(request, name).unwrap_or("")))
  }
  {
    status,
    control,
    date: date(headers, "date"),
    age: match find(headers, "age") {
      Some(text) => digits(trim(text))
      None => None
    },
    expires: date(headers, "expires"),
    last_modified: date(headers, "last-modified"),
    etag: match find(headers, "etag") {
      Some(text) =>
        Some(@conditional.Tag::decode(trim(text)[:])) catch {
          _ => None
        }
      None => None
    },
    vary,
    selects,
    sent,
    received,
  }
}

///|
/// The freshness lifetime in seconds, as §4.2.1 computes it, or `None` when the
/// response carries no explicit expiration time.
///
/// The rules are tried in the order the section gives them: `s-maxage` for a
/// shared cache, then `max-age`, then `Expires` minus `Date`. `Date` is the time
/// the message was received when the origin did not send one (§6.6.1 of
/// RFC 9110).
pub fn Entry::lifetime(self : Entry, shared~ : Bool = false) -> Int32? {
  if shared {
    match self.control.s_maxage {
      Some(n) => return Some(n)
      None => ()
    }
  }
  match self.control.max_age {
    Some(n) => return Some(n)
    None => ()
  }
  match self.expires {
    Some(expires) => {
      let from = match self.date {
        Some(date) => date
        None => self.received
      }
      Some(seconds(expires, from))
    }
    None => None
  }
}

///|
/// The freshness lifetime §4.2.2 would guess, or `None` when no guess is allowed.
///
/// A guess needs a `Last-Modified` to measure from and a response the specification
/// says may be guessed at: one whose status is heuristically cacheable, or one the
/// origin marked `public`. The fraction is the usual 10% of the age of the
/// representation when it arrived — the number the section suggests, and the one
/// browsers and squid settled on.
pub fn Entry::heuristic(self : Entry, fraction~ : Int32 = 10) -> Int32? {
  // An explicit time is never second-guessed (§4.2.2), and the guess needs a
  // response it is allowed to guess at.
  if self.lifetime() is Some(_) {
    return None
  }
  if !heuristically_cacheable(self.status) && !self.control.public {
    return None
  }
  match self.last_modified {
    None => None
    Some(modified) => {
      let from = match self.date {
        Some(date) => date
        None => self.received
      }
      let age = seconds(from, modified)
      if age <= 0 {
        Some(0)
      } else {
        Some(age * fraction / 100)
      }
    }
  }
}

///|
/// The lifetime a decision uses: the explicit one when there is one, and the guess
/// only when there is not (§4.2.2 forbids guessing over an explicit time).
pub fn Entry::fresh_for(self : Entry, shared~ : Bool = false) -> Int32? {
  match self.lifetime(shared~) {
    Some(n) => Some(n)
    None => self.heuristic()
  }
}

///|
/// How old the stored response is now, in seconds (§4.2.3).
///
/// The conservative form of the calculation: the apparent age from `Date` and the
/// corrected age from `Age` plus the time the response spent in flight, whichever
/// is larger, plus the time it has sat here.
pub fn Entry::current_age(self : Entry, now~ : @moondate.Moment) -> Int32 {
  let date_value = match self.date {
    Some(date) => date
    None => self.received
  }
  let apparent = if seconds(self.received, date_value) > 0 {
    seconds(self.received, date_value)
  } else {
    0
  }
  let delay = if seconds(self.received, self.sent) > 0 {
    seconds(self.received, self.sent)
  } else {
    0
  }
  let corrected = self.age.unwrap_or(0) + delay
  let initial = if apparent > corrected { apparent } else { corrected }
  let resident = if seconds(now, self.received) > 0 {
    seconds(now, self.received)
  } else {
    0
  }
  initial + resident
}

///|
/// The `Age` field to send with a response served from the store (§4): the
/// current age, replacing whatever `Age` the stored message carried.
pub fn Entry::aged(self : Entry, now~ : @moondate.Moment) -> (String, String) {
  ("age", self.current_age(now~).to_string())
}

///|
/// Whether the stored response is still fresh (§4.2).
pub fn Entry::fresh(
  self : Entry,
  now~ : @moondate.Moment,
  shared~ : Bool = false,
) -> Bool {
  match self.fresh_for(shared~) {
    // §5.2.2.1: a response is stale once its age is *greater* than the lifetime,
    // so the second it turns exactly is still fresh.
    Some(lifetime) => self.current_age(now~) <= lifetime
    None => false
  }
}

///|
/// Whether the response may be written down at all, by §3's list.
///
/// Every condition is a reason not to store, so this reads as the section does:
/// the method has to be one a cache here understands, the status final, `no-store`
/// absent, and something in the response has to say it may be kept — an explicit
/// lifetime, a `public`, or a status that is heuristically cacheable.
///
/// `understood` is whether this cache knows what the status code means, which is
/// what `must-understand` and a stored 206 or 304 turn on. `authorized` is whether
/// the request carried `Authorization`: a shared cache may not store such a
/// response unless one of the directives that says so is present (§3.5).
pub fn Entry::storable(
  self : Entry,
  verb~ : @method.Method,
  request~ : Control,
  shared~ : Bool = false,
  understood~ : Bool = true,
  authorized~ : Bool = false,
) -> Bool {
  let cached_method = match verb {
    @method.Method::Get | @method.Method::Head => true
    _ => false
  }
  if !cached_method {
    return false
  }
  // §3: the status has to be final, and a 206 or a 304 needs a cache that knows
  // what it means.
  if self.status < 200 {
    return false
  }
  if (self.status == 206 || self.status == 304) && !understood {
    return false
  }
  if self.control.must_understand && !understood {
    return false
  }
  // §5.2.2.3: a response with `must-understand` should also carry `no-store`, and
  // a cache that understands the status ignores it. Anything else obeys it.
  if self.control.no_store && !(self.control.must_understand && understood) {
    return false
  }
  if request.no_store {
    return false
  }
  if shared &&
    self.control.private_ &&
    self.control.private_fields.length() == 0 {
    return false
  }
  if shared && authorized {
    let allowed = self.control.public ||
      self.control.s_maxage is Some(_) ||
      self.control.must_revalidate
    if !allowed {
      return false
    }
  }
  self.control.public ||
  (self.control.private_ && !shared) ||
  self.expires is Some(_) ||
  self.control.max_age is Some(_) ||
  (shared && self.control.s_maxage is Some(_)) ||
  heuristically_cacheable(self.status)
}
