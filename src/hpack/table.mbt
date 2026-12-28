// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Why a header block was refused (RFC 7541 §6).
///
/// `Malformed` and `Index` are connection errors in HTTP/2 (RFC 9113 §4.3): the two
/// ends' dynamic tables have gone out of step and nothing after this point can be read.
/// `Exceeded` is not. The block was decoded to its end, so the table is in step, and
/// only this one field section is refused for being larger than the caller allows.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Index(got~ : Int32)
  Exceeded(limit~ : Int32, got~ : Int32)
}

///|
/// A refusal prints as the fault it is.
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Malformed(m) => logger.write_string("Malformed(" + m + ")")
    Index(got~) => logger.write_string("Index(got=\{got})")
    Exceeded(limit~, got~) =>
      logger.write_string("Exceeded(limit=\{limit}, got=\{got})")
  }
}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Refused with Show::{to_string, output}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
/// How many octets a dynamic table holds by default.
///
/// Four kibibytes is the value HTTP/2 gives `SETTINGS_HEADER_TABLE_SIZE` before either
/// end has said otherwise (RFC 9113 §6.5.2), so it is what both tables start at.
pub let limit : Int32 = 4096

///|
/// The 61-entry HPACK static header table (RFC 7541, Appendix A). Entry `i`
/// (0-based here) carries HPACK index `i + 1`; use `entry` for the
/// 1-based RFC lookup. Values are empty for name-only entries.
let ascii_table : Array[(String, String)] = [
  (":authority", ""),
  (":method", "GET"),
  (":method", "POST"),
  (":path", "/"),
  (":path", "/index.html"),
  (":scheme", "http"),
  (":scheme", "https"),
  (":status", "200"),
  (":status", "204"),
  (":status", "206"),
  (":status", "304"),
  (":status", "400"),
  (":status", "404"),
  (":status", "500"),
  ("accept-charset", ""),
  ("accept-encoding", "gzip, deflate"),
  ("accept-language", ""),
  ("accept-ranges", ""),
  ("accept", ""),
  ("access-control-allow-origin", ""),
  ("age", ""),
  ("allow", ""),
  ("authorization", ""),
  ("cache-control", ""),
  ("content-disposition", ""),
  ("content-encoding", ""),
  ("content-language", ""),
  ("content-length", ""),
  ("content-location", ""),
  ("content-range", ""),
  ("content-type", ""),
  ("cookie", ""),
  ("date", ""),
  ("etag", ""),
  ("expect", ""),
  ("expires", ""),
  ("from", ""),
  ("host", ""),
  ("if-match", ""),
  ("if-modified-since", ""),
  ("if-none-match", ""),
  ("if-range", ""),
  ("if-unmodified-since", ""),
  ("last-modified", ""),
  ("link", ""),
  ("location", ""),
  ("max-forwards", ""),
  ("proxy-authenticate", ""),
  ("proxy-authorization", ""),
  ("range", ""),
  ("referer", ""),
  ("refresh", ""),
  ("retry-after", ""),
  ("server", ""),
  ("set-cookie", ""),
  ("strict-transport-security", ""),
  ("transfer-encoding", ""),
  ("user-agent", ""),
  ("vary", ""),
  ("via", ""),
  ("www-authenticate", ""),
]

///|
/// Look up an HPACK static-table entry by its 1-based RFC index (`1..=61`),
/// returning `(name, value)` or `None` when the index is out of range.
pub fn entry(index : Int32) -> @header.Header? {
  if index < 1 || index > static_table.length() {
    None
  } else {
    Some(static_table[index - 1])
  }
}

///|
/// A string literal (RFC 7541 §5.2): the length as a seven-bit-prefix integer, then the
/// octets, with the `H` bit saying whether they are Huffman-coded.
///
/// `huffman` takes the shorter of the two forms, which is what an encoder does; `false`
/// writes the octets as they are, which is what a test with a published block needs.
///
/// A tie goes to the coded form, which is what RFC 7541's own examples do: it costs
/// nothing and leaves less of the value legible to anything reading the connection.
pub fn string(octets : BytesView, huffman~ : Bool = true) -> Bytes {
  let plain = octets.to_owned()
  if huffman && @huffman.size(octets) <= octets.length() {
    let coded = @huffman.encode(octets)
    let buf = Buffer()
    buf.write_bytesview(@prefix.encode(coded.length(), prefix=7, flags=0x80))
    buf.write_bytesview(coded)
    buf.to_bytes()
  } else {
    let buf = Buffer()
    buf.write_bytesview(@prefix.encode(plain.length(), prefix=7))
    buf.write_bytesview(plain)
    buf.to_bytes()
  }
}

///|
/// Decode an HPACK string literal from `data` at `offset`, returning `(octets,
/// bytes_consumed)`. The length is read as a 7-bit-prefix integer (the `H` bit
/// is masked off); this is the inverse of `string` for `H = 0`. Huffman decoding is not
/// applied here, so ask `@prefix.flagged` first if the literal may be coded.
pub fn read_literal(
  data : BytesView,
  offset : Int32,
) -> (Bytes, Int32) raise Refused {
  let (len, int_len) = reach(data, offset, 7)
  let start = offset + int_len
  // Bound the literal against the buffer without recomputing `start + len` (which
  // could wrap), so a length claiming more than remains raises instead of slicing OOB.
  if start > data.length() || len > data.length() - start {
    raise Malformed("HPACK string literal runs past the block")
  }
  (data[start:start + len].to_owned(), int_len + len)
}

// HPACK header compression: the dynamic table with size-bounded eviction
// (RFC 7541 §2.3.2, §4), the six header-field representations (§6.1–6.3), and a
// stateful encoder/decoder pair that share the static (§2.3.1) and dynamic index
// address spaces. Byte-oriented throughout so binary metadata (`-bin`) survives.

///|
/// ASCII/latin-1 `String` → `Bytes`, one octet per code unit. Used only for the
/// static table, whose entries are all ASCII (RFC 7541 Appendix A).
fn octets(s : String) -> Bytes {
  let buf = Buffer()
  for i = 0; i < s.length(); i = i + 1 {
    buf.write_byte((s[i].to_int() & 0xFF).to_byte())
  }
  buf.to_bytes()
}

///|
/// The static table as `(name, value)` octet pairs, in RFC index order (index 1
/// at position 0). Derived once from `static_table`.
pub let static_table : Array[@header.Header] = {
  let out : Array[@header.Header] = []
  for e in ascii_table {
    out.push({ name: octets(e.0), value: octets(e.1), })
  }
  out
}

// -- string literals with Huffman (RFC 7541 §5.2) ---------------------------

///|
/// Read an HPACK string literal at `offset`, resolving Huffman coding when the
/// `H` bit is set, returning `(octets, bytes_consumed)`. Unlike
/// `read_literal`, this applies Huffman decoding. Raises on bad Huffman.
pub fn read_string(
  data : BytesView,
  offset : Int32,
) -> (Bytes, Int32) raise Refused {
  let huff = @prefix.flagged(data, at=offset)
  let (raw, consumed) = read_literal(data, offset)
  if huff {
    (
      @huffman.decode(raw[:]) catch {
        e => raise Malformed("a Huffman string literal: \{e}")
      },
      consumed,
    )
  } else {
    (raw, consumed)
  }
}

// -- dynamic table (RFC 7541 §2.3.2, §4) ------------------------------------

///|
/// The HPACK dynamic table: a FIFO of recently seen `(name, value)` entries,
/// newest first (`entries[0]`), bounded by `limit` octets where each entry
/// costs `name.len + value.len + 32` (RFC 7541 §4.1). Adding evicts the oldest
/// entries until the newcomer fits; an entry larger than `limit` empties the
/// table and is not stored (§4.4).
pub(all) struct Table {
  mut entries : Array[(Bytes, Bytes)]
  mut size : Int32
  mut limit : Int32
}

///|
/// A new empty dynamic table bounded by `limit` octets (default 4096, the
/// HTTP/2 initial `SETTINGS_HEADER_TABLE_SIZE`).
pub fn Table::new(limit~ : Int32 = limit) -> Table {
  { entries: [], size: 0, limit, }
}

///|
fn cost(name : Bytes, value : Bytes) -> Int32 {
  name.length() + value.length() + 32
}

///|
/// Evict oldest entries until the table is within `limit`.
fn Table::evict(self : Table) -> Unit {
  while self.size > self.limit && self.entries.length() > 0 {
    let old = self.entries.remove(self.entries.length() - 1)
    self.size = self.size - cost(old.0, old.1)
  }
}

///|
/// Resize the table (a dynamic table size update, RFC 7541 §4.2), evicting to fit.
pub fn Table::resize(self : Table, limit : Int32) -> Unit {
  self.limit = limit
  self.evict()
}

///|
/// Insert `(name, value)` at the front, evicting oldest entries to make room. If
/// the entry alone exceeds `limit` the table ends up empty (RFC 7541 §4.4).
pub fn Table::add(self : Table, name : Bytes, value : Bytes) -> Unit {
  let sz = cost(name, value)
  while self.size + sz > self.limit && self.entries.length() > 0 {
    let old = self.entries.remove(self.entries.length() - 1)
    self.size = self.size - cost(old.0, old.1)
  }
  if sz <= self.limit {
    self.entries.insert(0, (name, value))
    self.size = self.size + sz
  }
}
