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

///|
/// The field an HPACK index names, across the static and dynamic tables together
/// (RFC 7541 §2.3.3): one through sixty-one are the static table, and everything above
/// is this table, newest first. `None` when the index names nothing.
pub fn Table::get(self : Table, index : Int32) -> @header.Header? {
  lookup(self, index)
}

///|
/// The ceiling this table evicts to keep under, in octets.
pub fn Table::limit(self : Table) -> Int32 {
  self.limit
}

///|
/// The number of entries currently in the dynamic table.
pub fn Table::count(self : Table) -> Int32 {
  self.entries.length()
}

///|
/// The current total size of the dynamic table in octets (§4.1 accounting).
pub fn Table::size(self : Table) -> Int32 {
  self.size
}

///|
/// Resolve an HPACK index against the combined static + dynamic address space
/// (RFC 7541 §2.3.3): `1..=61` index the static table; `62..` index the dynamic
/// table newest-first. Returns `None` when out of range.
fn lookup(dt : Table, index : Int32) -> @header.Header? {
  let fixed = static_table.length()
  if index >= 1 && index <= fixed {
    Some(static_table[index - 1])
  } else {
    let d = index - fixed - 1
    if d >= 0 && d < dt.entries.length() {
      Some({ name: dt.entries[d].0, value: dt.entries[d].1, })
    } else {
      None
    }
  }
}

///|
/// Encode a dynamic table size update (RFC 7541 §6.3): `001` prefix with the new
/// maximum size as a 5-bit-prefix integer.
pub fn size_update(limit : Int32) -> Bytes {
  let e = @prefix.encode(limit, prefix=5)
  let buf = Buffer()
  buf.write_byte((e[0].to_int() | 0x20).to_byte())
  buf.write_bytesview(e[1:].to_owned())
  buf.to_bytes()
}

// -- decoder (RFC 7541 §6) --------------------------------------------------

///|
/// A stateful HPACK decoder: it owns a dynamic table that persists across the
/// header blocks of a connection. `limit` is the peer-agreed hard cap
/// (`SETTINGS_HEADER_TABLE_SIZE`) a size update may not exceed.
pub(all) struct Decoder {
  table : Table
  mut limit : Int32
}

///|
/// A new decoder whose dynamic table is bounded by `limit` octets (also the
/// hard cap enforced on dynamic table size updates).
pub fn Decoder::new(limit~ : Int32 = limit) -> Decoder {
  { table: Table::new(limit~), limit, }
}

///|
/// Read a header-field name that is either indexed (`index != 0`) or a following
/// string literal (`index == 0`).
fn Decoder::read_name(
  self : Decoder,
  block : BytesView,
  index : Int32,
  off : Int32,
) -> (Bytes, Int32) raise Refused {
  if index == 0 {
    read_string(block, off)
  } else {
    match lookup(self.table, index) {
      Some(header) => (header.name, 0)
      None => raise Index(got=index)
    }
  }
}

///|
/// Decode one complete header block into its header list (RFC 7541 §6), mutating
/// the dynamic table for incrementally indexed fields and size updates.
///
/// `limit` bounds the list by RFC 7541 §4.1 size, each field's octets plus 32, which
/// is what `SETTINGS_MAX_HEADER_LIST_SIZE` counts. Past it the block is still decoded
/// to its end, so the dynamic table stays in step with the encoder, but no more fields
/// are kept, and then `Exceeded` is raised. A block of a few octets that names large
/// table entries over and over would otherwise decode to as much memory as the peer
/// liked.
pub fn Decoder::decode(
  self : Decoder,
  block : BytesView,
  limit? : Int32,
) -> Array[@header.Header] raise Refused {
  let out : Array[@header.Header] = []
  let mut size = 0
  let mut off = 0
  let n = block.length()
  let keep = (h : @header.Header) => {
    size = size + h.cost()
    match limit {
      Some(l) if size > l => ()
      _ => out.push(h)
    }
  }
  while off < n {
    let b = block[off].to_int()
    if (b & 0x80) != 0 {
      // §6.1 Indexed @header.Header Field.
      let (index, consumed) = reach(block, off, 7)
      off = off + consumed
      if index == 0 {
        raise Malformed("indexed header field with index 0")
      }
      match lookup(self.table, index) {
        Some(header) => keep(header)
        None => raise Index(got=index)
      }
    } else if (b & 0x40) != 0 {
      // §6.2.1 Literal @header.Header Field with Incremental Indexing.
      let (index, consumed) = reach(block, off, 6)
      off = off + consumed
      let (name, name_consumed) = self.read_name(block, index, off)
      off = off + name_consumed
      let (value, value_consumed) = read_string(block, off)
      off = off + value_consumed
      self.table.add(name, value)
      keep({ name, value, })
    } else if (b & 0x20) != 0 {
      // §6.3 Dynamic Table Size Update, which §4.2 allows only at the start of a block.
      if size > 0 {
        raise Malformed("a dynamic table size update after a field")
      }
      let (wanted, consumed) = reach(block, off, 5)
      off = off + consumed
      if wanted > self.limit {
        raise Malformed(
          "a dynamic table size update to \{wanted}, past the agreed \{self.limit}",
        )
      }
      self.table.resize(wanted)
    } else {
      // §6.2.2 without indexing (0x00) / §6.2.3 never indexed (0x10); 4-bit prefix.
      let (index, consumed) = reach(block, off, 4)
      off = off + consumed
      let (name, name_consumed) = self.read_name(block, index, off)
      off = off + name_consumed
      let (value, value_consumed) = read_string(block, off)
      off = off + value_consumed
      keep({ name, value, })
    }
  }
  match limit {
    Some(l) if size > l => raise Exceeded(limit=l, got=size)
    _ => out
  }
}

// -- encoder (RFC 7541 §6) --------------------------------------------------

///|
/// A stateful HPACK encoder: it owns a dynamic table mirroring the decoder's, and
/// prefers indexed representations. `huffman` selects Huffman string literals when
/// they are shorter.
pub(all) struct Encoder {
  table : Table
  mut huffman : Bool
}

///|
/// A new encoder bounded by `limit` octets; `huffman` (default `true`) enables
/// the shorter-of-two string-literal heuristic.
pub fn Encoder::new(limit~ : Int32 = limit, huffman~ : Bool = true) -> Encoder {
  { table: Table::new(limit~), huffman, }
}

///|
/// Find the best index for `(name, value)`: an exact `(idx, true)` match, else a
/// name-only `(idx, false)` match, else `(0, false)` for no match at all.
fn Encoder::find(self : Encoder, name : Bytes, value : Bytes) -> (Int32, Bool) {
  let fixed = static_table.length()
  let mut name_idx = 0
  for i = 0; i < fixed; i = i + 1 {
    let e = static_table[i]
    let n = e.name
    let v = e.value
    if n == name {
      if v == value {
        return (i + 1, true)
      }
      if name_idx == 0 {
        name_idx = i + 1
      }
    }
  }
  for d = 0; d < self.table.entries.length(); d = d + 1 {
    let (n, v) = self.table.entries[d]
    if n == name {
      let idx = fixed + 1 + d
      if v == value {
        return (idx, true)
      }
      if name_idx == 0 {
        name_idx = idx
      }
    }
  }
  (name_idx, false)
}

///|
fn Encoder::literal(self : Encoder, octets : Bytes) -> Bytes {
  string(octets[:], huffman=self.huffman)
}

///|
/// Encode a header list into a header block (RFC 7541 §6), using indexed fields
/// where possible and literal-with-incremental-indexing otherwise (mutating the
/// dynamic table to mirror what the peer decoder will build). The output decodes
/// back to the same header list via `Decoder`.
pub fn Encoder::encode(
  self : Encoder,
  headers : ArrayView[@header.Header],
) -> Bytes {
  let buf = Buffer()
  for h in headers {
    let (idx, exact) = self.find(h.name, h.value)
    if exact {
      buf.write_bytesview(@prefix.encode(idx, prefix=7, flags=0x80))
    } else {
      if idx != 0 {
        buf.write_bytesview(@prefix.encode(idx, prefix=6, flags=0x40))
      } else {
        buf.write_byte(b'\x40')
        buf.write_bytesview(self.literal(h.name))
      }
      buf.write_bytesview(self.literal(h.value))
      self.table.add(h.name, h.value)
    }
  }
  buf.to_bytes()
}

///|
/// A prefix integer, with `moonvar`'s refusal folded into this package's: a header block
/// that does not parse is one fault however far in the number went wrong.
fn reach(
  b : BytesView,
  at : Int32,
  prefix : Int32,
) -> (Int32, Int32) raise Refused {
  @prefix.decode(b, at~, prefix~) catch {
    e => raise Malformed("a prefix integer: \{e}")
  }
}
