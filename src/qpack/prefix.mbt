// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Reconstruct the absolute Required Insert Count from its encoded form, `max_entries`, and
/// the number of inserts the decoder has processed (RFC 9204 §4.5.1.1).
pub fn insert_count(
  encoded : Int32,
  max_entries : Int32,
  total_inserts : Int32,
) -> Int32 raise Refused {
  if encoded == 0 {
    return 0
  }
  let full_range = 2 * max_entries
  if encoded > full_range {
    raise Malformed("QPACK encoded Required Insert Count exceeds 2*MaxEntries")
  }
  let max_value = total_inserts + max_entries
  let max_wrapped = max_value / full_range * full_range
  let mut ric = max_wrapped + encoded - 1
  if ric > max_value {
    if ric <= full_range {
      raise Malformed("QPACK Required Insert Count decode underflow")
    }
    ric = ric - full_range
  }
  if ric == 0 {
    raise Malformed("QPACK Required Insert Count of 0 encoded as non-zero")
  }
  ric
}

///|
/// Decode a field-section prefix (RFC 9204 §4.5.1), given `max_entries` and the decoder's
/// total inserts so far. Returns `(req_insert_count, base, bytes-consumed)`, or `None` on a
/// partial read.
pub fn read_prefix(
  input : BytesView,
  max_entries : Int32,
  total_inserts : Int32,
) -> (Int32, Int32, Int32)? raise Refused {
  let (enc_ric, ric_len) = match partial(input, 8) {
    Some(v) => v
    None => return None
  }
  let req_insert_count = insert_count(enc_ric, max_entries, total_inserts)
  if input.length() <= ric_len {
    return None
  }
  let sign = (input[ric_len].to_int() & 0x80) != 0
  let (delta_base, base_len) = match partial(input[ric_len:], 7) {
    Some(v) => v
    None => return None
  }
  let base = if sign {
    req_insert_count - delta_base - 1
  } else {
    req_insert_count + delta_base
  }
  Some((req_insert_count, base, ric_len + base_len))
}

// The QPACK dynamic table (RFC 9204 §3.2): a FIFO of name/value entries that the encoder-
// stream instructions drive. Each entry costs `name.length() + value.length() + 32` toward
// the table size (§3.2.1); inserting evicts the oldest entries until the newcomer fits, or
// fails if it can never fit (§3.2.2). Entries keep a stable absolute index across evictions
// (§3.2.4); the encoder stream addresses them by a relative index counted back from the most
// recent insertion (§3.2.5). Applying an instruction resolves its name — from the static
// table, from a dynamic entry, or a literal — and inserts. This is the table the field-line
// decoder will read once dynamic references are enabled.

///|
/// A QPACK dynamic table: the live entries, the bytes they occupy, the capacity, the count
/// of entries ever inserted (the next absolute index), and how many have been evicted.
pub(all) struct Table {
  entries : Array[(Bytes, Bytes)]
  mut used : Int32
  mut capacity : Int32
  mut insert_count : Int32
  mut dropped : Int32
}

///|
/// A fresh, empty dynamic table with the given capacity in bytes.
pub fn Table::new(capacity : Int32) -> Table {
  { entries: [], used: 0, capacity, insert_count: 0, dropped: 0, }
}

///|
/// The size an entry occupies in the table: its name and value octets plus 32 (RFC 9204
/// §3.2.1).
pub fn cost(name : Bytes, value : Bytes) -> Int32 {
  name.length() + value.length() + 32
}

///|
/// Evict oldest entries until `incoming` more bytes would fit under the capacity, or the
/// table is empty (RFC 9204 §3.2.2).
fn Table::evict_to_fit(self : Table, incoming : Int32) -> Unit {
  while self.used + incoming > self.capacity && self.entries.length() > 0 {
    let (n, v) = self.entries[0]
    self.used = self.used - cost(n, v)
    let _ = self.entries.remove(0)
    self.dropped = self.dropped + 1
  }
}

///|
/// Set the table capacity, evicting whatever no longer fits (RFC 9204 §3.2.3).
pub fn Table::resize(self : Table, capacity : Int32) -> Unit {
  self.capacity = capacity
  self.evict_to_fit(0)
}

///|
/// Insert an entry, evicting as needed. Returns `false` (adding nothing) when the entry
/// cannot fit even in an empty table (RFC 9204 §3.2.2).
pub fn Table::insert(self : Table, name : Bytes, value : Bytes) -> Bool {
  let size = cost(name, value)
  self.evict_to_fit(size)
  if self.used + size > self.capacity {
    return false
  }
  self.entries.push((name, value))
  self.used = self.used + size
  self.insert_count = self.insert_count + 1
  true
}

///|
/// The entry at absolute index `abs_index`, or `None` if it has been evicted or never
/// existed (RFC 9204 §3.2.4).
pub fn Table::get(self : Table, abs_index : Int32) -> (Bytes, Bytes)? {
  let pos = abs_index - self.dropped
  if pos < 0 || pos >= self.entries.length() {
    None
  } else {
    Some(self.entries[pos])
  }
}

///|
/// The entry at encoder-stream relative index `rel` (0 = most recently inserted, RFC 9204
/// §3.2.5).
pub fn Table::relative(self : Table, rel : Int32) -> (Bytes, Bytes)? {
  self.get(self.insert_count - 1 - rel)
}

///|
/// Apply an encoder-stream instruction to the table (RFC 9204 §4.3): set the capacity, or
/// insert an entry whose name comes from the static table, a dynamic entry (by relative
/// index), or a literal. Returns whether the resulting insert fit (always `true` for a
/// capacity change). Raises if a referenced name index is out of range.
pub fn Table::apply(self : Table, inst : Change) -> Bool raise Refused {
  match inst {
    SetCapacity(capacity) => {
      self.resize(capacity)
      true
    }
    InsertLiteral(name~, value~) => self.insert(name, value)
    Insert(is_static~, index~, value~) => {
      let name = if is_static {
        match entry(index) {
          Some(h) => h.name
          None =>
            raise Malformed(
              "static name index out of range: " + index.to_string(),
            )
        }
      } else {
        match self.relative(index) {
          Some((n, _)) => n
          None =>
            raise Malformed(
              "dynamic name index out of range: " + index.to_string(),
            )
        }
      }
      self.insert(name, value)
    }
    Duplicate(index~) =>
      match self.relative(index) {
        Some((n, v)) => self.insert(n, v)
        None =>
          raise Malformed("duplicate index out of range: " + index.to_string())
      }
  }
}

// QPACK field-line encoding (RFC 9204 §4.5): a field section is an encoded-field-
// section prefix followed by a run of field lines, each a header rendered as an indexed
// reference into the static table, a literal value with a static name reference, or a
// fully literal name and value. Strings carry an H bit selecting Huffman coding (RFC
// 7541 Appendix B, the same table HPACK uses — reused from moonrpc). This encoder never
// uses the dynamic table, so it emits a zero insert-count prefix and only static/literal
// representations, which is a complete and interoperable QPACK encoder (RFC 9204 §2.1
// permits an encoder to never index dynamically). The decoder reads those back; a field
// line that references the dynamic table is reported as unsupported (that layer is
// built separately).

///|
/// Encode a QPACK string literal: the `H` bit at position `prefix` (set when the
/// data is Huffman-coded), `pattern` in the bits above it, the octet length as a
/// `prefix`-prefix integer, then the (raw or Huffman) octets.
pub fn string(
  data : Bytes,
  prefix : Int32,
  pattern : Int32,
  huffman : Bool,
) -> Bytes {
  let payload = if huffman { @huffman.encode(data) } else { data }
  let h_bit = if huffman { 1 << prefix } else { 0 }
  let buf = Buffer()
  buf.write_bytesview(
    @prefix.encode(payload.length(), prefix~, flags=pattern | h_bit),
  )
  buf.write_bytesview(payload)
  buf.to_bytes()
}

///|
/// Decode a QPACK string literal whose length uses a `prefix`-prefix integer and
/// whose `H` bit sits at position `prefix`. Returns `(octets, bytes-consumed)`, or
/// `None` when the string has not fully arrived.
pub fn read_string(
  input : BytesView,
  prefix : Int32,
) -> (Bytes, Int32)? raise Refused {
  if input.length() == 0 {
    return None
  }
  let huffman = ((input[0].to_int() >> prefix) & 1) == 1
  let (length, len_consumed) = match partial(input, prefix) {
    Some(v) => v
    None => return None
  }
  if input.length() < len_consumed + length {
    return None
  }
  let raw = input[len_consumed:len_consumed + length].to_owned()
  let data = if huffman {
    @huffman.decode(raw) catch {
      e => raise Malformed("huffman decode: " + e.to_string())
    }
  } else {
    raw
  }
  Some((data, len_consumed + length))
}
