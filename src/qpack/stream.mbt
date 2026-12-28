// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Encode a header list as a QPACK field section over the static table only: a
/// zero-insert-count / zero-base prefix, then one field line per header — an indexed
/// static entry for an exact match, a static name reference plus a literal value when
/// the name is known, or a fully literal name and value otherwise. `huffman` chooses
/// whether literal strings are Huffman-coded.
pub fn encode(headers : Array[@header.Header], huffman~ : Bool = true) -> Bytes {
  let buf = Buffer()
  // Encoded Field Section Prefix (RFC 9204 §4.5.1): Required Insert Count = 0 (no
  // dynamic entries), then S = 0 with Delta Base = 0.
  buf.write_byte(0)
  buf.write_byte(0)
  for header in headers {
    let name = header.name
    let value = header.value
    match find(name, value) {
      // Indexed Field Line (§4.5.2), static table: `1 T=1 | Index(6-bit prefix)`.
      Some(index) =>
        buf.write_bytesview(@prefix.encode(index, prefix=6, flags=0xc0))
      None =>
        match find_name(name) {
          // Literal Field Line With Name Reference (§4.5.4), static: `0 1 N=0 T=1 |
          // Name Index(4-bit prefix)`, then the value string (7-bit prefix).
          Some(index) => {
            buf.write_bytesview(@prefix.encode(index, prefix=4, flags=0x50))
            buf.write_bytesview(string(value, 7, 0, huffman))
          }
          // Literal Field Line With Literal Name (§4.5.6): `0 0 1 N=0 H | Name
          // Length(3-bit prefix)`, the name, then the value string.
          None => {
            buf.write_bytesview(string(name, 3, 0x20, huffman))
            buf.write_bytesview(string(value, 7, 0, huffman))
          }
        }
    }
  }
  buf.to_bytes()
}

///|
/// Decode a QPACK field section (encoded over the static table) back into its header
/// list. The prefix's insert count and base are read and required to be zero (this
/// decoder resolves static references only); a field line that references the dynamic
/// table is reported as unsupported.
pub fn decode(input : Bytes) -> Array[@header.Header] raise Refused {
  let view = input[:]
  // Encoded Field Section Prefix: Required Insert Count then S + Delta Base.
  let (insert_count, ric_len) = match partial(view, 8) {
    Some(v) => v
    None => raise Malformed("truncated field section prefix (insert count)")
  }
  if insert_count != 0 {
    raise Malformed("non-zero Required Insert Count needs the dynamic table")
  }
  let (_base, base_len) = match partial(view[ric_len:], 7) {
    Some(v) => v
    None => raise Malformed("truncated field section prefix (base)")
  }
  let mut off = ric_len + base_len
  let headers : Array[@header.Header] = []
  while off < view.length() {
    let b0 = view[off].to_int()
    if (b0 & 0x80) != 0 {
      // Indexed Field Line (§4.5.2): bit 6 is T (1 = static table).
      if (b0 & 0x40) == 0 {
        raise Malformed("dynamic-table indexed field line unsupported")
      }
      let (index, consumed) = reach(view, off, 6)
      headers.push(static_entry(index))
      off += consumed
    } else if (b0 & 0x40) != 0 {
      // Literal Field Line With Name Reference (§4.5.4): bit 4 is T.
      if (b0 & 0x10) == 0 {
        raise Malformed("dynamic-table name reference unsupported")
      }
      let (index, name_consumed) = reach(view, off, 4)
      let name = static_entry(index).name
      off += name_consumed
      let (value, value_consumed) = read_string_at(view, off, 7)
      headers.push({ name, value, })
      off += value_consumed
    } else if (b0 & 0x20) != 0 {
      // Literal Field Line With Literal Name (§4.5.6): name string uses a 3-bit prefix.
      let (name, name_consumed) = read_string_at(view, off, 3)
      off += name_consumed
      let (value, value_consumed) = read_string_at(view, off, 7)
      headers.push({ name, value, })
      off += value_consumed
    } else {
      // 0b0000_xxxx: Indexed / Literal With Post-Base Index — dynamic-table only.
      raise Malformed("post-base (dynamic-table) field line unsupported")
    }
  }
  headers
}

///|
/// The static-table entry at `index`, or raise if the index is out of range.
fn static_entry(index : Int32) -> @header.Header raise Refused {
  match entry(index) {
    Some(entry) => entry
    None => raise Malformed("static index out of range: " + index.to_string())
  }
}

///|
/// Decode a string starting at `off` in `view`, raising on truncation.
fn read_string_at(
  view : BytesView,
  off : Int32,
  prefix : Int32,
) -> (Bytes, Int32) raise Refused {
  match read_string(view[off:], prefix) {
    Some(v) => v
    None => raise Malformed("truncated field-line string")
  }
}

// Decoding a QPACK field section that references the dynamic table (RFC 9204 §4.5). The
// static-only decoder in field.mbt handles the representations that need no table
// state; this one reads the full section prefix (Required Insert Count and Base) and then
// resolves every representation, including the four that address the dynamic table: an
// indexed line by relative index (§4.5.2, T=0) or post-base index (§4.5.3), and a literal
// line whose name comes from a dynamic entry by relative (§4.5.4, T=0) or post-base
// (§4.5.5) index. A field-line relative index counts back from Base — index 0 is the entry
// at absolute index Base-1 (§3.2.6) — while a post-base index counts up from Base. This is
// the decode path a server uses to read a peer's dynamically indexed headers.

///|
/// The dynamic entry a field-line relative index selects: absolute index `base - 1 - rel`
/// (RFC 9204 §3.2.6), decoded to strings.
fn relative_of(
  table : Table,
  base : Int32,
  rel : Int32,
) -> @header.Header raise Refused {
  match table.get(base - 1 - rel) {
    Some((n, v)) => { name: n, value: v, }
    None =>
      raise Malformed(
        "QPACK dynamic relative index out of range: " + rel.to_string(),
      )
  }
}

///|
/// The dynamic entry a post-base index selects: absolute index `base + post` (RFC 9204
/// §3.2.6), decoded to strings.
fn postbase(
  table : Table,
  base : Int32,
  post : Int32,
) -> @header.Header raise Refused {
  match table.get(base + post) {
    Some((n, v)) => { name: n, value: v, }
    None =>
      raise Malformed("QPACK post-base index out of range: " + post.to_string())
  }
}

///|
/// Decode a QPACK field section that may reference the dynamic `table`, given `max_entries`
/// (from the negotiated maximum table capacity). Reads the section prefix, then every field
/// line — static or dynamic, indexed or literal, pre- or post-base — into the header list.
/// Raises if a reference is out of range or the section is malformed.
pub fn decode_with(
  input : Bytes,
  table : Table,
  max_entries : Int32,
) -> Array[@header.Header] raise Refused {
  let view = input[:]
  let (_ric, base, prefix_len) = match
    read_prefix(view, max_entries, table.insert_count) {
    Some(v) => v
    None => raise Malformed("truncated field section prefix")
  }
  let headers : Array[@header.Header] = []
  let mut off = prefix_len
  while off < view.length() {
    let b0 = view[off].to_int()
    if (b0 & 0x80) != 0 {
      // Indexed Field Line (§4.5.2): T at bit 6 (1 = static).
      let is_static = (b0 & 0x40) != 0
      let (index, consumed) = reach(view, off, 6)
      headers.push(
        if is_static {
          static_entry(index)
        } else {
          relative_of(table, base, index)
        },
      )
      off += consumed
    } else if (b0 & 0x40) != 0 {
      // Literal Field Line With Name Reference (§4.5.4): T at bit 4.
      let is_static = (b0 & 0x10) != 0
      let (index, name_consumed) = reach(view, off, 4)
      let name = if is_static {
        static_entry(index).name
      } else {
        relative_of(table, base, index).name
      }
      off += name_consumed
      let (value, value_consumed) = read_string_at(view, off, 7)
      headers.push({ name, value, })
      off += value_consumed
    } else if (b0 & 0x20) != 0 {
      // Literal Field Line With Literal Name (§4.5.6).
      let (name, name_consumed) = read_string_at(view, off, 3)
      off += name_consumed
      let (value, value_consumed) = read_string_at(view, off, 7)
      headers.push({ name, value, })
      off += value_consumed
    } else if (b0 & 0x10) != 0 {
      // Indexed Field Line With Post-Base Index (§4.5.3): `0001` + index (4-bit prefix).
      let (index, consumed) = reach(view, off, 4)
      headers.push(postbase(table, base, index))
      off += consumed
    } else {
      // Literal Field Line With Post-Base Name Reference (§4.5.5): `0000 N` + name index
      // (3-bit prefix), then the value.
      let (index, name_consumed) = reach(view, off, 3)
      let name = postbase(table, base, index).name
      off += name_consumed
      let (value, value_consumed) = read_string_at(view, off, 7)
      headers.push({ name, value, })
      off += value_consumed
    }
  }
  headers
}

// A QPACK encoder that indexes into the dynamic table (RFC 9204 §2.1, §4.5). It pairs the
// two outputs a real encoder produces: the encoder-stream instructions that populate the
// decoder's dynamic table, and the field section that references those entries. The strategy
// here is the simple, always-index one the RFC permits: a header that matches the static
// table exactly is referenced there directly; otherwise the entry is inserted into the
// dynamic table (with a static name reference when the name is known, else a literal name)
// and the field line references it by relative index. An entry too large for the table falls
// back to a literal field line. Sections use Base = the post-insertion insert count, so every
// dynamic reference is a pre-Base relative index. This closes the loop with the dynamic
// decoder: apply the instructions to a peer table, then decode the section against it.

///|
/// How a single header is rendered in the field section.
priv enum Ref {
  RefStatic(Int32)
  RefDynamic(Int32) // absolute index in the dynamic table
  RefLiteral(Bytes, Bytes)
}
