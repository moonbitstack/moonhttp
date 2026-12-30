// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Media type registered by RFC 9457 for Problem Details JSON documents.
pub let media_type : String = "application/problem+json"

///|
/// RFC 9457 Problem Details object carrying standard and extension members.
#derive(Eq, Debug)
pub(all) struct Problem {
  kind : String
  status : Int32?
  title : String?
  detail : String?
  instance : String?
  extensions : Map[String, @json.Json]
}

///|
pub extend Problem with Eq::{equal, not_equal}

///|
pub extend Problem with Debug::{to_repr}

///|
pub fn Problem::new(
  kind~ : String = "about:blank",
  status? : Int32,
  title? : String,
  detail? : String,
  instance? : String,
  extensions? : Map[String, @json.Json],
) -> Problem {
  {
    kind,
    status,
    title,
    detail,
    instance,
    extensions: match extensions {
      Some(ext) => ext
      None => Map([])
    },
  }
}

///|
/// Map a `@moonward.ErrorClass` directly onto an RFC 9457 `Problem`.
pub fn Problem::from_error_class(
  cls : @moonward.ErrorClass,
  detail? : String,
  kind? : String,
) -> Problem {
  let status = cls.http_status()
  let title = match cls {
    Refused => "Bad Request"
    Exceeded => "Too Many Requests"
    Broken => "Internal Server Error"
  }
  Problem::new(
    kind=match kind {
      Some(k) => k
      None => "about:blank"
    },
    status~,
    title~,
    detail?,
  )
}

///|
/// Encode as an RFC 9457 JSON value, preserving extension members.
pub fn Problem::to_json(self : Problem) -> @json.Json {
  let obj : Map[String, @json.Json] = Map([])
  obj["type"] = @json.Json::string(self.kind)
  match self.status {
    Some(s) => obj["status"] = @json.Json::number(s.to_double())
    None => ()
  }
  match self.title {
    Some(t) => obj["title"] = @json.Json::string(t)
    None => ()
  }
  match self.detail {
    Some(d) => obj["detail"] = @json.Json::string(d)
    None => ()
  }
  match self.instance {
    Some(i) => obj["instance"] = @json.Json::string(i)
    None => ()
  }
  for k, v in self.extensions {
    if k != "type" &&
      k != "status" &&
      k != "title" &&
      k != "detail" &&
      k != "instance" {
      obj[k] = v
    }
  }
  @json.Json::object(obj)
}

///|
/// Encode as UTF-8 JSON text.
pub fn Problem::encode(self : Problem) -> String {
  @moonjson.dumps(self.to_json())
}

///|
/// Errors raised while decoding an RFC 9457 JSON payload.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Malformed(_) => @moonward.ErrorClass::Refused
  }
}

///|
/// Decode an RFC 9457 `Problem` from JSON text.
pub fn Problem::decode(text : StringView) -> Problem raise Refused {
  let root = @moonjson.loads(text) catch {
    _ => raise Malformed("invalid JSON in problem details")
  }
  let obj = match root {
    Object(m) => m
    _ => raise Malformed("problem details must be a JSON object")
  }
  let kind = match obj.get("type") {
    Some(String(s)) => s
    Some(_) => raise Malformed("problem type must be a string")
    None => "about:blank"
  }
  let status = match obj.get("status") {
    Some(Number(n, ..)) => Some(n.to_int())
    Some(_) => raise Malformed("problem status must be a number")
    None => None
  }
  let title = match obj.get("title") {
    Some(String(s)) => Some(s)
    Some(_) => raise Malformed("problem title must be a string")
    None => None
  }
  let detail = match obj.get("detail") {
    Some(String(s)) => Some(s)
    Some(_) => raise Malformed("problem detail must be a string")
    None => None
  }
  let instance = match obj.get("instance") {
    Some(String(s)) => Some(s)
    Some(_) => raise Malformed("problem instance must be a string")
    None => None
  }
  let extensions : Map[String, @json.Json] = Map([])
  for k, v in obj {
    if k != "type" &&
      k != "status" &&
      k != "title" &&
      k != "detail" &&
      k != "instance" {
      extensions[k] = v
    }
  }
  { kind, status, title, detail, instance, extensions, }
}
