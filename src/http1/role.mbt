// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The transitions that follow from where both sides stand, rather than from an
/// event.
fn Conn::settle(self : Conn) -> Unit {
  let proposed = self.upgrade || self.connect
  if proposed && self.client is Done {
    self.client = MightSwitch
  }
  if !proposed && self.client is MightSwitch {
    self.client = Done
  }
  if !self.keep {
    if self.client is Done {
      self.client = MustClose
    }
    if self.server is Done {
      self.server = MustClose
    }
  }
  match (self.client, self.server) {
    (MightSwitch, Switched) => self.client = Switched
    (Closed, Done | Idle) | (Error, Done) => self.server = MustClose
    (Done | Idle, Closed) | (Done, Error) => self.client = MustClose
    _ => ()
  }
}

///|
fn what(event : Event) -> String {
  match event {
    Request(_) => "a request"
    Response(_) => "a response"
    Informational(_) => "an informational response"
    Data(_) => "body data"
    End(_) => "the end of a message"
    Closed => "a close"
    NeedData | Paused => "a read-only event"
  }
}

// -- reading ------------------------------------------------------------------

///|
fn reading(body : Body) -> Reading {
  match body {
    Empty => Length(0)
    Sized(n) => Length(n)
    Chunked => Size
    Closed => ToClose
  }
}

///|
/// The next event in the held octets, before the state machine sees it.
fn Conn::read(self : Conn) -> Event raise Refused {
  let data = self.held[self.at:]
  match self.theirs() {
    Idle | SendResponse => self.head(data)
    SendBody => self.body(data)
    _ => {
      if data.length() > 0 {
        raise Malformed("octets after the last message")
      }
      if self.eof {
        Closed
      } else {
        NeedData
      }
    }
  }
}

///|
fn Conn::head(self : Conn, data : BytesView) -> Event raise Refused {
  match self.role {
    Server => {
      let (r, used) = request(data, limits=self.limits) catch {
        Partial => return self.wait(data.length() == 0)
        e => raise e
      }
      self.at = self.at + used
      Request(r)
    }
    Client => {
      let (r, used) = response(data, verb=self.verb, limits=self.limits) catch {
        Partial => return self.wait(data.length() == 0)
        e => raise e
      }
      self.at = self.at + used
      if r.status < 200 {
        Informational(r)
      } else {
        Response(r)
      }
    }
  }
}

///|
fn Conn::body(self : Conn, data : BytesView) -> Event raise Refused {
  match self.reading {
    Length(0) => End([])
    Length(n) =>
      match self.take(data, n) {
        Some(part) => {
          self.reading = Length(n - part.length())
          Data(part)
        }
        None => self.wait(false)
      }
    Size => {
      let (size, used) = chunk_size(data) catch {
        Partial => return self.wait(false)
        e => raise e
      }
      if size == 0 {
        let (trailers, more) = trailer(data[used:]) catch {
          Partial => return self.wait(false)
          e => raise e
        }
        self.at = self.at + used + more
        return End(trailers)
      }
      self.at = self.at + used
      self.reading = Within(size)
      self.body(data[used:])
    }
    Within(n) =>
      match self.take(data, n) {
        Some(part) => {
          let left = n - part.length()
          self.reading = if left == 0 { Break } else { Within(left) }
          Data(part)
        }
        None => self.wait(false)
      }
    Break => {
      match data {
        [b'\n', ..] => self.at = self.at + 1
        [b'\r', b'\n', ..] => self.at = self.at + 2
        [] | [b'\r'] => return self.wait(false)
        _ => raise Malformed("a chunk not terminated by a break")
      }
      self.reading = Size
      self.body(self.held[self.at:])
    }
    ToClose =>
      if data.length() > 0 {
        self.at = self.held.length()
        Data(data.to_owned())
      } else if self.eof {
        End([])
      } else {
        NeedData
      }
  }
}

///|
/// Up to `n` held octets, or `None` when none are held.
fn Conn::take(self : Conn, data : BytesView, n : Int32) -> Bytes? {
  if data.length() == 0 {
    return None
  }
  let k = if data.length() < n { data.length() } else { n }
  self.at = self.at + k
  Some(data[0:k].to_owned())
}

///|
/// What an incomplete event comes to: more octets to wait for, a peer that left
/// between messages, or a peer that left partway through one.
fn Conn::wait(self : Conn, between : Bool) -> Event raise Refused {
  if !self.eof {
    return NeedData
  }
  if between && self.theirs() is Idle {
    return Closed
  }
  raise Malformed("the peer closed partway through a message")
}

// -- writing ------------------------------------------------------------------

///|
fn Conn::write(self : Conn, event : Event) -> Bytes raise Refused {
  match event {
    Request(r) => {
      guard self.role is Client else {
        raise Order("a server does not send requests")
      }
      let body = framing(r.fields, true) catch {
        e => raise Order("a request whose framing does not read: \{e}")
      }
      self.process(Client, event)
      self.writing = match body {
        Chunked => Chunks
        Sized(n) => Length(n)
        _ => Length(0)
      }
      r.encode()
    }
    Informational(r) => {
      guard self.role is Server else {
        raise Order("a client does not send responses")
      }
      guard r.status >= 100 && r.status < 200 else {
        raise Order("an informational status is 1xx")
      }
      self.process(Server, event)
      r.encode()
    }
    Response(r) => {
      guard self.role is Server else {
        raise Order("a client does not send responses")
      }
      guard r.status >= 200 && r.status < 1000 else {
        raise Order("a final status is three digits from 200")
      }
      let (r, writing) = self.frame(r)
      self.process(Server, Response(r))
      self.writing = writing
      r.encode()
    }
    Data(d) => {
      self.process(self.role, event)
      match self.writing {
        Length(n) => {
          if d.length() > n {
            raise Order("more body than the message declared")
          }
          self.writing = Length(n - d.length())
          d
        }
        Chunks => if d.length() == 0 { b"" } else { chunk(d[:]) }
        ToClose => d
        Silent => b""
      }
    }
    End(trailers) => {
      self.process(self.role, event)
      match self.writing {
        Chunks => last_chunk(trailers~)
        Silent => b""
        Length(n) => {
          if n > 0 {
            raise Order("a body that ended short of its Content-Length")
          }
          if trailers.length() > 0 {
            raise Order("trailer fields need a chunked body")
          }
          b""
        }
        ToClose => {
          if trailers.length() > 0 {
            raise Order("trailer fields need a chunked body")
          }
          b""
        }
      }
    }
    Closed => {
      self.process(self.role, event)
      b""
    }
    NeedData | Paused => raise Order("not an event one sends")
  }
}

///|
/// A response with its framing fields made true, and how its body is written
/// (h11's `_clean_up_response_headers_for_sending`).
fn Conn::frame(self : Conn, r : Response) -> (Response, Writing) raise Refused {
  let head = self.verb == "HEAD"
  let mut fields = r.fields.copy()
  // A response nobody asked for, an error answering a request that did not parse,
  // ends the connection.
  let mut close = !self.keep ||
    !r.keep_alive ||
    self.server is Idle ||
    token(fields, "connection", "close")
  let writing : Writing = if r.status == 204 ||
    r.status == 304 ||
    (self.verb == "CONNECT" && r.status < 300) {
    Length(0)
  } else {
    let declared = framing(fields, false) catch {
      e => raise Order("a response whose framing does not read: \{e}")
    }
    match declared {
      Sized(n) => if head { Silent } else { Length(n) }
      Empty if find(fields, "content-length") is Some(_) =>
        if head {
          Silent
        } else {
          Length(0)
        }
      _ => {
        fields = without(fields, "content-length")
        fields = without(fields, "transfer-encoding")
        if self.peer == "HTTP/1.1" {
          fields.push(@header.Header::of("transfer-encoding", "chunked"))
          if head {
            Silent
          } else {
            Chunks
          }
        } else if head {
          Silent
        } else {
          close = true
          ToClose
        }
      }
    }
  }
  if close {
    fields = closing(fields)
  } else if self.peer == "HTTP/1.0" && find(fields, "connection") is None {
    fields.push(@header.Header::of("connection", "keep-alive"))
  }
  ({ ..r, fields, keep_alive: !close, }, writing)
}

///|
fn without(
  fields : Array[@header.Header],
  name : String,
) -> Array[@header.Header] {
  let n = ascii(name)
  fields.filter(f => f.name != n)
}

///|
/// The fields with `Connection` saying `close`: other connection options are
/// kept, `keep-alive` is dropped.
fn closing(fields : Array[@header.Header]) -> Array[@header.Header] {
  let options : Array[String] = []
  for f in fields {
    if f.name == ascii("connection") {
      for o in text(f.value[:]).split(",") {
        let o = o.trim().to_owned().to_lower()
        if o != "" && o != "keep-alive" && !options.contains(o) {
          options.push(o)
        }
      }
    }
  }
  if !options.contains("close") {
    options.push("close")
  }
  let out = without(fields, "connection")
  out.push(@header.Header::of("connection", options.join(", ")))
  out
}
