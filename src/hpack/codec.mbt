// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
