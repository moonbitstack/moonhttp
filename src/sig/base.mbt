// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// An RFC 9421 covered component identifier with optional parameters (`bs`,
/// `sf`, `key`, `req`, `name`, `tr`).
#derive(Eq, Debug)
pub(all) struct ComponentId {
  name : String
  params : @sfv.Params
}

///|
pub extend ComponentId with Eq::{equal, not_equal}

///|
pub extend ComponentId with Debug::{to_repr}

///|
pub fn ComponentId::of(name : String, params? : @sfv.Params) -> ComponentId {
  {
    name: lower(name),
    params: match params {
      Some(p) => p
      None => @sfv.Params::empty()
    },
  }
}

///|
/// Serialize a component identifier in RFC 9421 canonical form.
pub fn ComponentId::serialize(self : ComponentId) -> String {
  @sfv.serialize_item(
    @sfv.SfvItem::of(@sfv.BareItem::Str(self.name), params=self.params),
  )
}

///|
/// Metadata parameters describing an HTTP message signature (`Signature-Input`).
#derive(Eq, Debug)
pub(all) struct SigParams {
  components : Array[ComponentId]
  created : @moondate.Moment?
  expires : @moondate.Moment?
  nonce : String?
  alg : String?
  keyid : String?
  tag : String?
}

///|
pub extend SigParams with Eq::{equal, not_equal}

///|
pub extend SigParams with Debug::{to_repr}

///|
pub fn SigParams::new(
  components : Array[ComponentId],
  created? : @moondate.Moment,
  expires? : @moondate.Moment,
  nonce? : String,
  alg? : String,
  keyid? : String,
  tag? : String,
) -> SigParams {
  { components, created, expires, nonce, alg, keyid, tag, }
}

///|
/// Serialize `@signature-params` inner list according to RFC 9421 §2.3.
pub fn SigParams::serialize(self : SigParams) -> String {
  let items : Array[@sfv.SfvItem] = []
  for cid in self.components {
    items.push(
      @sfv.SfvItem::of(@sfv.BareItem::Str(cid.name), params=cid.params),
    )
  }
  let params = @sfv.Params::empty()
  match self.created {
    Some(m) =>
      match m.epoch() {
        Some(s) => params.set("created", @sfv.BareItem::Int(s))
        None => ()
      }
    None => ()
  }
  match self.expires {
    Some(m) =>
      match m.epoch() {
        Some(s) => params.set("expires", @sfv.BareItem::Int(s))
        None => ()
      }
    None => ()
  }
  match self.nonce {
    Some(n) => params.set("nonce", @sfv.BareItem::Str(n))
    None => ()
  }
  match self.alg {
    Some(a) => params.set("alg", @sfv.BareItem::Str(a))
    None => ()
  }
  match self.keyid {
    Some(k) => params.set("keyid", @sfv.BareItem::Str(k))
    None => ()
  }
  match self.tag {
    Some(t) => params.set("tag", @sfv.BareItem::Str(t))
    None => ()
  }
  let dict = @sfv.SfvDict::new()
  dict.set("s", @sfv.Member::Inner({ items, params, }))
  let full = @sfv.serialize_dict(dict)
  // Strip leading "s=".
  full[2:].to_owned()
}

///|
/// Minimal message context for resolving RFC 9421 derived components and fields.
pub(all) struct Message {
  method_ : String?
  target_uri : String?
  authority : String?
  scheme : String?
  request_target : String?
  path : String?
  query : String?
  status : Int32?
  fields : Array[(String, String)]
}

///|
pub fn Message::new(
  method_? : String,
  target_uri? : String,
  authority? : String,
  scheme? : String,
  request_target? : String,
  path? : String,
  query? : String,
  status? : Int32,
  fields? : Array[(String, String)],
) -> Message {
  {
    method_,
    target_uri,
    authority,
    scheme,
    request_target,
    path,
    query,
    status,
    fields: match fields {
      Some(f) => f
      None => []
    },
  }
}

///|
fn Message::resolve(self : Message, cid : ComponentId) -> String raise Refused {
  match cid.name {
    "@method" =>
      match self.method_ {
        Some(v) => v
        None => raise MissingComponent("@method")
      }
    "@target-uri" =>
      match self.target_uri {
        Some(v) => v
        None => raise MissingComponent("@target-uri")
      }
    "@authority" =>
      match self.authority {
        Some(v) => v
        None => raise MissingComponent("@authority")
      }
    "@scheme" =>
      match self.scheme {
        Some(v) => v
        None => raise MissingComponent("@scheme")
      }
    "@request-target" =>
      match self.request_target {
        Some(v) => v
        None => raise MissingComponent("@request-target")
      }
    "@path" =>
      match self.path {
        Some(v) => v
        None => raise MissingComponent("@path")
      }
    "@query" =>
      match self.query {
        Some(v) => v
        None => raise MissingComponent("@query")
      }
    "@status" =>
      match self.status {
        Some(s) => s.to_string()
        None => raise MissingComponent("@status")
      }
    name => {
      let target = lower(name)
      let values : Array[String] = []
      for pair in self.fields {
        if lower(pair.0) == target {
          values.push(trim(pair.1))
        }
      }
      if values.length() == 0 {
        raise MissingComponent(target)
      }
      let out = StringBuilder()
      for i in 0..<values.length() {
        if i > 0 {
          out.write_string(", ")
        }
        out.write_string(values[i])
      }
      out.to_string()
    }
  }
}

///|
/// Construct the RFC 9421 §2.5 canonical signature base string.
pub fn signature_base(
  msg : Message,
  params : SigParams,
) -> String raise Refused {
  let out = StringBuilder()
  for cid in params.components {
    out.write_string(cid.serialize())
    out.write_string(": ")
    out.write_string(msg.resolve(cid))
    out.write_char('\n')
  }
  out.write_string("\"@signature-params\": ")
  out.write_string(params.serialize())
  out.to_string()
}

///|
fn trim(text : String) -> String {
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
