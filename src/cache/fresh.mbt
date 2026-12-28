// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Whether a request's fields match the ones the stored response was selected by
/// (§4.1).
///
/// `*` in `Vary` means the response varied on something the field names cannot
/// say, and never matches: §4.1 has a cache treat it as not reusable.
pub fn Entry::vary_matches(
  self : Entry,
  headers : ArrayView[(String, String)],
) -> Bool {
  for (name, want) in self.selects {
    if name == "*" {
      return false
    }
    let got = match find(headers, name) {
      Some(value) => trim(value)
      None => ""
    }
    if got != want {
      return false
    }
  }
  true
}

///|
/// What to do with the stored response for this request (§4), which is the whole
/// of the reuse decision.
///
/// The order is the section's: the request has to match what was stored, then the
/// response has to be fresh — or allowed to be served stale — or be worth
/// validating. `connected` is whether the origin can be reached at all, because
/// `must-revalidate` turns a stale response into an error rather than a reuse when
/// it cannot (§5.2.2.2).
///
/// `stale-if-error` and `stale-while-revalidate` are not folded in here: both are
/// about a request that has already gone to the origin, so the caller applies them
/// once it knows how that went.
pub fn Entry::verdict(
  self : Entry,
  request~ : Control,
  presented~ : ArrayView[(String, String)],
  now~ : @moondate.Moment,
  shared~ : Bool = false,
  connected~ : Bool = true,
) -> Verdict {
  if !self.vary_matches(presented) {
    return Miss
  }
  // §5.2.1.5 is about storing, and a cache that answered from the store anyway
  // would be doing the thing the client asked it not to; it is never obliged to
  // reuse, so refusing here is allowed and is what the client meant.
  if request.no_store {
    return Miss
  }
  let age = self.current_age(now~)
  let lifetime = self.fresh_for(shared~)
  let fresh = match lifetime {
    // §5.2.2.1: stale when the age is greater than the lifetime, and not before.
    Some(lifetime) => age <= lifetime
    None => false
  }
  if fresh {
    // §5.2.2.4: an unqualified `no-cache` response is validated before every use,
    // and §5.2.1.4 is the client asking for the same thing.
    if self.control.no_cache && self.control.no_cache_fields.length() == 0 {
      return Validate
    }
    if request.no_cache {
      return Validate
    }
    match request.min_fresh {
      Some(wanted) =>
        match lifetime {
          Some(lifetime) => if lifetime < age + wanted { return Validate }
          None => ()
        }
      None => ()
    }
    match request.max_age {
      Some(ceiling) => if age > ceiling { return Validate }
      None => ()
    }
    return Serve
  }
  // Stale. §4.2.4: a directive may forbid serving it, and without one the client
  // has to have said it will take it.
  let forbidden = self.control.no_cache ||
    self.control.must_revalidate ||
    (shared && self.control.proxy_revalidate) ||
    (shared && self.control.s_maxage is Some(_))
  if !forbidden && connected {
    match request.max_stale {
      Some(Any) => return Serve
      Some(Within(extra)) =>
        match lifetime {
          Some(lifetime) => if age <= lifetime + extra { return Serve }
          None => ()
        }
      None => ()
    }
  }
  if self.etag is Some(_) || self.last_modified is Some(_) {
    Validate
  } else {
    Miss
  }
}

///|
/// The fields that turn this request into a conditional one (§4.3.1), ready to be
/// added to the ones already going.
///
/// The entity tag goes in `If-None-Match` when there is one, and the timestamp in
/// `If-Modified-Since` too — the section notes that both are usually sent, so that
/// an intermediary that predates entity tags still answers usefully.
pub fn Entry::conditional(self : Entry) -> Array[(String, String)] {
  let out : Array[(String, String)] = []
  match self.etag {
    Some(tag) => out.push(("if-none-match", tag.encode()))
    None => ()
  }
  match self.last_modified {
    Some(when) => {
      let text = when.http_text() catch { _ => "" }
      if text.length() > 0 {
        out.push(("if-modified-since", text))
      }
    }
    None => ()
  }
  out
}

///|
/// The freshening a 304 does to a stored response (§4.3.4): the new response's
/// fields replace the stored ones, and the stored body stays.
///
/// Only the fields a 304 may carry are taken, because that is all a 304 has. The
/// clock starts again from the validation.
pub fn Entry::freshened(
  self : Entry,
  headers~ : ArrayView[(String, String)],
  received~ : @moondate.Moment,
) -> Entry {
  let fresh = Entry::read(
    status=self.status,
    headers~,
    request=[],
    sent=received,
    received~,
  )
  {
    ..self,
    control: fresh.control,
    date: either(fresh.date, self.date),
    expires: either(fresh.expires, self.expires),
    last_modified: either(fresh.last_modified, self.last_modified),
    etag: either(fresh.etag, self.etag),
    age: fresh.age,
    received,
    sent: received,
  }
}

// --------------------------------------------------------------- the fields

///|
/// The first field of that name, matched without regard to case (§5.1).
fn find(headers : ArrayView[(String, String)], name : String) -> String? {
  for (field, value) in headers {
    if lower(field) == name {
      return Some(value)
    }
  }
  None
}

///|
/// A date field, or `None` when it is absent or unreadable.
fn date(
  headers : ArrayView[(String, String)],
  name : String,
) -> @moondate.Moment? {
  match find(headers, name) {
    None => None
    Some(text) => Some(@moondate.http(trim(text)[:])) catch { _ => None }
  }
}

///|
/// The field names a `Vary` value lists, lowercased (§4.1).
fn names(value : String) -> Array[String] {
  let out : Array[String] = []
  for piece in value.split(",") {
    let one = lower(trim(piece.to_owned()))
    if one.length() > 0 {
      out.push(one)
    }
  }
  out
}

///|
/// The seconds between two instants, truncated towards zero — HTTP counts in whole
/// seconds everywhere it counts (§1.2.2).
fn seconds(later : @moondate.Moment, earlier : @moondate.Moment) -> Int32 {
  match later.diff(earlier) {
    Some(span) => span.seconds().to_int()
    None => 0
  }
}

///|
/// The seconds at the front of an `Age`, and nothing of whatever follows.
///
/// §5.1's grammar is delta-seconds and nothing else, but an `Age` carrying an
/// extension parameter is still unambiguous about its seconds, and reading them
/// can only make a response look older than it is — the safe direction. A value
/// with no digits at all is no age, and the field is ignored.
fn digits(text : String) -> Int32? {
  let mut out = 0
  let mut seen = false
  for c in text {
    let digit = c.to_int() - 0x30
    if digit < 0 || digit > 9 {
      break
    }
    seen = true
    if out < 0x7FFFFFF {
      out = out * 10 + digit
    }
  }
  if seen {
    Some(out)
  } else {
    None
  }
}

///|
/// The first of two optional values that is there, which is how a 304's fields
/// replace a stored response's only where the 304 carried them.
fn[T] either(first : T?, second : T?) -> T? {
  match first {
    Some(value) => Some(value)
    None => second
  }
}
