// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Parsed RFC 9110 weighted preference entry (`value;q=weight`).
#derive(Eq, Debug)
pub(all) struct Weighted {
  value : String
  /// Quality value scaled to `0..1000` (`q=1.000` => `1000`).
  quality : Int32
}

///|
pub extend Weighted with Eq::{equal, not_equal}

///|
pub extend Weighted with Debug::{to_repr}

///|
/// Parse an `Accept`, `Accept-Encoding`, or `Accept-Language` header into
/// `(value, quality)` entries ordered by preference.
pub fn parse_accept(header : StringView) -> Array[Weighted] {
  let out : Array[Weighted] = []
  let raw = header.to_owned()
  for part in split_char(raw, ',') {
    let trimmed = trim_ows(part)
    if trimmed.length() == 0 {
      continue
    }
    let segs = split_char(trimmed, ';')
    let value = ascii_lower(trim_ows(segs[0]))
    if value.length() == 0 {
      continue
    }
    let mut quality = 1000
    for i in 1..<segs.length() {
      let param = trim_ows(segs[i])
      if param.has_prefix("q=") || param.has_prefix("Q=") {
        quality = parse_q(param[2:].to_owned())
      }
    }
    out.push({ value, quality, })
  }
  out
}

///|
/// Select the best media type from `offered` against an `Accept` header using
/// RFC 9110 §12.5.1 quality and specificity rules.
pub fn negotiate_media(
  accept : StringView,
  offered : ArrayView[String],
) -> String? {
  let prefs = parse_accept(accept)
  let mut best : String? = None
  let mut best_q = 0
  let mut best_spec = -1
  for cand in offered {
    let cl = ascii_lower(cand)
    let (ct, cs) = split_media(cl)
    let mut cand_q = 0
    let mut cand_spec = -1
    for p in prefs {
      let (pt, ps) = split_media(p.value)
      let spec = if pt == "*" && ps == "*" {
        0
      } else if pt == ct && ps == "*" {
        1
      } else if pt == ct && ps == cs {
        2
      } else {
        -1
      }
      if spec > cand_spec {
        cand_spec = spec
        cand_q = p.quality
      }
    }
    if cand_q > 0 &&
      (cand_q > best_q || (cand_q == best_q && cand_spec > best_spec)) {
      best_q = cand_q
      best_spec = cand_spec
      best = Some(cand)
    }
  }
  best
}

///|
/// Select the best content coding from `offered` against `Accept-Encoding`.
pub fn negotiate_encoding(
  accept : StringView,
  offered : ArrayView[String],
) -> String? {
  negotiate_token(accept, offered)
}

///|
/// Select the best language tag from `offered` against `Accept-Language`.
pub fn negotiate_lang(
  accept : StringView,
  offered : ArrayView[String],
) -> String? {
  let prefs = parse_accept(accept)
  let mut best : String? = None
  let mut best_q = 0
  let mut best_len = -1
  for cand in offered {
    let cl = ascii_lower(cand)
    let mut cand_q = 0
    let mut cand_len = -1
    for p in prefs {
      let pl = p.value
      let len = if pl == "*" {
        0
      } else if cl == pl || cl.has_prefix(pl + "-") {
        pl.length()
      } else {
        -1
      }
      if len > cand_len {
        cand_len = len
        cand_q = p.quality
      }
    }
    if cand_q > 0 &&
      (cand_q > best_q || (cand_q == best_q && cand_len > best_len)) {
      best_q = cand_q
      best_len = cand_len
      best = Some(cand)
    }
  }
  best
}

///|
fn negotiate_token(accept : StringView, offered : ArrayView[String]) -> String? {
  let prefs = parse_accept(accept)
  let mut best : String? = None
  let mut best_q = 0
  let mut best_spec = -1
  for cand in offered {
    let cl = ascii_lower(cand)
    let mut cand_q = 0
    let mut cand_spec = -1
    for p in prefs {
      let spec = if p.value == "*" { 0 } else if p.value == cl { 1 } else { -1 }
      if spec > cand_spec {
        cand_spec = spec
        cand_q = p.quality
      }
    }
    if cand_q > 0 &&
      (cand_q > best_q || (cand_q == best_q && cand_spec > best_spec)) {
      best_q = cand_q
      best_spec = cand_spec
      best = Some(cand)
    }
  }
  best
}

///|
/// A parsed RFC 8288 Web Linking entry (`<uri>; rel="preload"; as="script"`).
#derive(Eq, Debug)
pub(all) struct Link {
  target : String
  params : Array[(String, String)]
}

///|
pub extend Link with Eq::{equal, not_equal}

///|
pub extend Link with Debug::{to_repr}

///|
pub fn Link::new(target : String, params? : Array[(String, String)]) -> Link {
  {
    target,
    params: match params {
      Some(p) => p
      None => []
    },
  }
}

///|
pub fn Link::encode(self : Link) -> String {
  let out = StringBuilder()
  out.write_char('<')
  out.write_string(self.target)
  out.write_char('>')
  for pair in self.params {
    out.write_string("; ")
    out.write_string(pair.0)
    out.write_string("=\"")
    out.write_string(pair.1)
    out.write_char('"')
  }
  out.to_string()
}

///|
/// Parse an RFC 8288 `Link` header containing one or more comma-separated links.
pub fn parse_links(header : StringView) -> Array[Link] {
  let out : Array[Link] = []
  let raw = header.to_owned()
  for entry in split_char(raw, ',') {
    let t = trim_ows(entry)
    if !t.has_prefix("<") {
      continue
    }
    match t.find(">") {
      None => continue
      Some(gt) => {
        let target = t[1:gt].to_owned()
        let params : Array[(String, String)] = []
        let rest = t[gt + 1:].to_owned()
        for p in split_char(rest, ';') {
          let pt = trim_ows(p)
          if pt.length() == 0 {
            continue
          }
          match pt.find("=") {
            Some(eq) => {
              let k = ascii_lower(trim_ows(pt[:eq].to_owned()))
              let mut v = trim_ows(pt[eq + 1:].to_owned())
              if v.length() >= 2 && v[0] == '"' && v[v.length() - 1] == '"' {
                v = v[1:v.length() - 1].to_owned()
              }
              params.push((k, v))
            }
            None => ()
          }
        }
        out.push({ target, params, })
      }
    }
  }
  out
}

///|
fn split_media(text : String) -> (String, String) {
  match text.find("/") {
    Some(at) => (text[:at].to_owned(), text[at + 1:].to_owned())
    None => (text, "*")
  }
}

///|
fn parse_q(text : String) -> Int32 {
  let t = trim_ows(text)
  if t == "1" || t == "1.0" || t == "1.00" || t == "1.000" {
    return 1000
  }
  if t == "0" {
    return 0
  }
  if t.has_prefix("0.") {
    let frac = t[2:].to_owned()
    let mut val = 0
    let mut scale = 100
    for i in 0..<frac.length() {
      if i >= 3 {
        break
      }
      let d = frac[i].to_int() - 0x30
      if d < 0 || d > 9 {
        return 0
      }
      val += d * scale
      scale /= 10
    }
    return val
  }
  0
}

///|
fn split_char(text : String, sep : Char) -> Array[String] {
  let out : Array[String] = []
  let mut buf = StringBuilder()
  let mut quoted = false
  for ch in text {
    if ch == '"' {
      quoted = !quoted
      buf.write_char(ch)
    } else if ch == sep && !quoted {
      out.push(buf.to_string())
      buf = StringBuilder()
    } else {
      buf.write_char(ch)
    }
  }
  out.push(buf.to_string())
  out
}

///|
fn trim_ows(text : String) -> String {
  let mut start = 0
  let mut stop = text.length()
  while start < stop && (text[start] == ' ' || text[start] == '\t') {
    start += 1
  }
  while stop > start && (text[stop - 1] == ' ' || text[stop - 1] == '\t') {
    stop -= 1
  }
  text[start:stop].to_owned()
}

///|
fn ascii_lower(text : String) -> String {
  let out = StringBuilder()
  for ch in text {
    let n = ch.to_int()
    out.write_char(
      if n >= 0x41 && n <= 0x5a {
        (n + 32).unsafe_to_char()
      } else {
        ch
      },
    )
  }
  out.to_string()
}
