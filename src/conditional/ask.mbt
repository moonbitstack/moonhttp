// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The five precondition fields of one request (§13.1), already read.
#derive(Eq, Debug)
pub(all) struct Ask {
  /// `If-Match` (§13.1.1).
  matching : Tags?
  /// `If-None-Match` (§13.1.2).
  none_matching : Tags?
  /// `If-Modified-Since` (§13.1.3).
  modified_since : @moondate.Moment?
  /// `If-Unmodified-Since` (§13.1.4).
  unmodified_since : @moondate.Moment?
  /// `If-Range` (§13.1.5).
  ranging : Validator?
}

///|
pub extend Ask with Eq::{equal, not_equal}

///|
pub extend Ask with Debug::{to_repr}

///|
/// A request that carried no preconditions at all.
pub let ask : Ask = {
  matching: None,
  none_matching: None,
  modified_since: None,
  unmodified_since: None,
  ranging: None,
}

///|
/// The preconditions a request carried, named one at a time.
pub fn Ask::new(
  matching? : Tags,
  none_matching? : Tags,
  modified_since? : @moondate.Moment,
  unmodified_since? : @moondate.Moment,
  ranging? : Validator,
) -> Ask {
  { matching, none_matching, modified_since, unmodified_since, ranging, }
}

///|
/// Pull the five fields out of a request's headers.
///
/// Names match without regard to case (§5.1). Two lines of one list-valued field
/// are one list (§5.3), so the tag fields are joined before reading; the date
/// fields are not lists, so a repeat is ignored.
///
/// A field present but unreadable comes back absent, per §13.1.3 and §13.1.4.
pub fn Ask::read(headers : ArrayView[(String, String)]) -> Ask {
  let matching = StringBuilder()
  let none_matching = StringBuilder()
  let mut modified_since = None
  let mut unmodified_since = None
  let mut ranging = None
  for pair in headers {
    match lower(pair.0) {
      "if-match" => join(matching, pair.1)
      "if-none-match" => join(none_matching, pair.1)
      "if-modified-since" =>
        if modified_since is None {
          modified_since = date(pair.1)
        }
      "if-unmodified-since" =>
        if unmodified_since is None {
          unmodified_since = date(pair.1)
        }
      "if-range" =>
        if ranging is None {
          ranging = Some(Validator::decode(pair.1)) catch { _ => None }
        }
      _ => ()
    }
  }
  {
    matching: Some(Tags::decode(matching.to_string())) catch {
      _ => None
    },
    none_matching: Some(Tags::decode(none_matching.to_string())) catch {
      _ => None
    },
    modified_since,
    unmodified_since,
    ranging,
  }
}

///|
fn join(out : StringBuilder, value : String) -> Unit {
  if out.to_string().length() > 0 {
    out.write_string(", ")
  }
  out.write_string(value)
}

///|
fn date(value : String) -> @moondate.Moment? {
  Some(@moondate.http(value)) catch {
    _ => None
  }
}

// -------------------------------------------------------------- the verdict

///|
/// Weigh the preconditions in the order §13.2.2 sets out.
///
/// `verb` is the request method (`method` is reserved). It decides what a failed
/// `If-None-Match` means: 304 for a `GET` or `HEAD`, 412 otherwise. No default —
/// guessing `GET` would tell a `PUT` its copy is current.
///
/// `etag` and `modified` are what the server holds; `present` is whether it
/// holds anything at all, which is all `*` asks.
pub fn Ask::evaluate(
  self : Ask,
  verb~ : String,
  etag? : Tag,
  modified? : @moondate.Moment,
  present~ : Bool = true,
) -> Verdict {
  let reading = verb == "GET" || verb == "HEAD"
  match self.matching {
    Some(matching) => if !matches(matching, etag, present) { return Failed }
    None =>
      match self.unmodified_since {
        Some(since) => if changed(modified, since) { return Failed }
        None => ()
      }
  }
  match self.none_matching {
    Some(none_matching) =>
      if matches_weakly(none_matching, etag, present) {
        return if reading { Fresh } else { Failed }
      }
    None =>
      if reading {
        match self.modified_since {
          Some(since) => if !changed(modified, since) { return Fresh }
          None => ()
        }
      }
  }
  Go
}

///|
/// Whether `If-Range` still holds, and so whether a `Range` may be honoured
/// (§13.1.5). Absent holds: no condition, nothing in the way.
///
/// Both kinds compare strongly, and a weak tag is refused rather than compared —
/// "may these octets be spliced onto yours" is what a weak tag may not answer.
pub fn Ask::unchanged(
  self : Ask,
  etag? : Tag,
  modified? : @moondate.Moment,
) -> Bool {
  match self.ranging {
    None => true
    Some(Marked(given)) =>
      match etag {
        Some(etag) => given.same(etag)
        None => false
      }
    Some(Dated(given)) =>
      match (modified.bind(fn(m) { m.epoch() }), given.epoch()) {
        (Some(ours), Some(theirs)) => ours == theirs
        _ => false
      }
  }
}

///|
/// `If-Match` (§13.1.1): `*` asks whether anything is there, a list whether one
/// member strongly equals what is.
fn matches(tags : Tags, etag : Tag?, present : Bool) -> Bool {
  match (tags, etag) {
    (Any, _) => present
    (These(_), None) => false
    (These(tags), Some(etag)) => {
      for tag in tags {
        if tag.same(etag) {
          return true
        }
      }
      false
    }
  }
}

///|
/// `If-None-Match` (§13.1.2), answered the way the field is named: true means
/// one matched, which fails the condition.
fn matches_weakly(tags : Tags, etag : Tag?, present : Bool) -> Bool {
  match (tags, etag) {
    (Any, _) => present
    (These(_), None) => false
    (These(tags), Some(etag)) => {
      for tag in tags {
        if tag.alike(etag) {
          return true
        }
      }
      false
    }
  }
}

///|
/// Whether the representation changed after `since` (§13.1.3, §13.1.4).
///
/// Unknown counts as changed. Both sections say only when the condition is
/// false, and say nothing about a representation with no date.
fn changed(modified : @moondate.Moment?, since : @moondate.Moment) -> Bool {
  match (modified.bind(fn(m) { m.epoch() }), since.epoch()) {
    (Some(ours), Some(theirs)) => ours > theirs
    _ => true
  }
}

// ------------------------------------------------------------------ plumbing

///|
fn trim(text : StringView) -> StringView {
  let mut lo = 0
  let mut hi = text.length()
  while lo < hi && space(text[lo].to_int()) {
    lo += 1
  }
  while hi > lo && space(text[hi - 1].to_int()) {
    hi -= 1
  }
  text[lo:hi]
}

///|
fn space(c : Int32) -> Bool {
  c == 0x20 || c == 0x09
}

///|
fn lower(text : String) -> String {
  let out = StringBuilder()
  for i = 0; i < text.length(); i = i + 1 {
    let b = text[i].to_int()
    if b >= 0x41 && b <= 0x5A {
      out.write_char((b + 32).unsafe_to_char())
    } else {
      out.write_char(b.unsafe_to_char())
    }
  }
  out.to_string()
}
