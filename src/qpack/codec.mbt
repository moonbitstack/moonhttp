// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Encode `headers` with dynamic indexing over `table` (the encoder's view, mutated by the
/// inserts). Returns the encoder-stream instruction block and the field section. `max_entries`
/// comes from the negotiated maximum table capacity.
pub fn encode_with(
  headers : Array[@header.Header],
  table : Table,
  max_entries : Int32,
  huffman~ : Bool = true,
) -> (Bytes, Bytes) {
  let instr = Buffer()
  let refs : Array[Ref] = []
  for header in headers {
    let name = header.name
    let value = header.value
    match find(name, value) {
      Some(index) => refs.push(RefStatic(index))
      None => {
        let name_bytes = name
        let value_bytes = value
        if cost(name_bytes, value_bytes) <= table.capacity {
          let inst = match find_name(name) {
            Some(name_index) =>
              Insert(is_static=true, index=name_index, value=value_bytes)
            None => InsertLiteral(name=name_bytes, value=value_bytes)
          }
          instr.write_bytesview(Change::encode(inst, huffman~))
          // apply cannot raise here: the name index (if any) is a valid static entry and
          // the value fits the capacity.
          let _ = table.apply(inst) catch { _ => false }
          refs.push(RefDynamic(table.insert_count - 1))
        } else {
          refs.push(RefLiteral(name_bytes, value_bytes))
        }
      }
    }
  }
  let base = table.insert_count
  let section = Buffer()
  section.write_bytesview(prefix(base, base, max_entries))
  for r in refs {
    match r {
      RefStatic(index) =>
        section.write_bytesview(@prefix.encode(index, prefix=6, flags=0xc0))
      RefDynamic(abs) =>
        section.write_bytesview(
          @prefix.encode(base - 1 - abs, prefix=6, flags=0x80),
        )
      RefLiteral(name, value) => {
        section.write_bytesview(string(name, 3, 0x20, huffman))
        section.write_bytesview(string(value, 7, 0, huffman))
      }
    }
  }
  (instr.to_bytes(), section.to_bytes())
}

// QPACK encoder- and decoder-stream instructions (RFC 9204 §4.3, §4.4). The encoder
// stream carries the instructions that mutate the dynamic table — set its capacity, insert
// an entry (by name reference or with a literal name), or duplicate an existing entry — and
// the decoder stream carries the acknowledgements that let the encoder reclaim table space:
// a section acknowledgement, a stream cancellation, and an insert-count increment. Each
// instruction is a pattern in the high bits of its first byte over a QPACK prefixed integer
// (and, for inserts, string literals). This is the wire codec the dynamic-table state
// machine drives; the table itself is built on top of it.

///|
/// An encoder-stream instruction (RFC 9204 §4.3).
#derive(Eq, Debug)
pub(all) enum Change {
  /// Set Dynamic Table Capacity (§4.3.1): `001` + capacity (5-bit prefix).
  SetCapacity(Int32)
  /// Insert With Name Reference (§4.3.2): `1` + T (static/dynamic) + name index (6-bit
  /// prefix), then the value string.
  Insert(is_static~ : Bool, index~ : Int32, value~ : Bytes)
  /// Insert With Literal Name (§4.3.3): `01` + H + name length (5-bit prefix) + name,
  /// then the value string.
  InsertLiteral(name~ : Bytes, value~ : Bytes)
  /// Duplicate (§4.3.4): `000` + index (5-bit prefix).
  Duplicate(index~ : Int32)
}

///|
/// A decoder-stream instruction (RFC 9204 §4.4).
#derive(Eq, Debug)
pub(all) enum Ack {
  /// Section Acknowledgement (§4.4.1): `1` + stream id (7-bit prefix).
  Section(stream_id~ : Int32)
  /// Stream Cancellation (§4.4.2): `01` + stream id (6-bit prefix).
  Cancel(stream_id~ : Int32)
  /// Insert Count Increment (§4.4.3): `00` + increment (6-bit prefix).
  Increment(increment~ : Int32)
}

///|
/// Encode an encoder-stream instruction (RFC 9204 §4.3). `huffman` chooses whether the
/// literal strings of the insert instructions are Huffman-coded.
pub fn Change::encode(inst : Change, huffman~ : Bool = true) -> Bytes {
  match inst {
    SetCapacity(capacity) => @prefix.encode(capacity, prefix=5, flags=0x20)
    Insert(is_static~, index~, value~) => {
      let buf = Buffer()
      buf.write_bytesview(
        @prefix.encode(
          index,
          prefix=6,
          flags=0x80 | (if is_static { 0x40 } else { 0 }),
        ),
      )
      buf.write_bytesview(string(value, 7, 0, huffman))
      buf.to_bytes()
    }
    InsertLiteral(name~, value~) => {
      let buf = Buffer()
      buf.write_bytesview(string(name, 5, 0x40, huffman))
      buf.write_bytesview(string(value, 7, 0, huffman))
      buf.to_bytes()
    }
    Duplicate(index~) => @prefix.encode(index, prefix=5, flags=0x00)
  }
}

///|
/// Decode one encoder-stream instruction from the front of `input` (RFC 9204 §4.3),
/// dispatching on the pattern in the first byte's high bits. Returns `(instruction,
/// bytes-consumed)`, or `None` when the instruction has not fully arrived.
pub fn Change::decode(input : BytesView) -> (Change, Int32)? raise Refused {
  if input.length() == 0 {
    return None
  }
  let b0 = input[0].to_int()
  if (b0 & 0x80) != 0 {
    let is_static = (b0 & 0x40) != 0
    let (index, ic) = match partial(input, 6) {
      Some(v) => v
      None => return None
    }
    match read_string(input[ic:], 7) {
      Some((value, vc)) => Some((Insert(is_static~, index~, value~), ic + vc))
      None => None
    }
  } else if (b0 & 0x40) != 0 {
    let (name, nc) = match read_string(input, 5) {
      Some(v) => v
      None => return None
    }
    match read_string(input[nc:], 7) {
      Some((value, vc)) => Some((InsertLiteral(name~, value~), nc + vc))
      None => None
    }
  } else if (b0 & 0x20) != 0 {
    match partial(input, 5) {
      Some((capacity, cc)) => Some((SetCapacity(capacity), cc))
      None => None
    }
  } else {
    match partial(input, 5) {
      Some((index, dc)) => Some((Duplicate(index~), dc))
      None => None
    }
  }
}

///|
/// Encode a decoder-stream instruction (RFC 9204 §4.4).
pub fn Ack::encode(inst : Ack) -> Bytes {
  match inst {
    Section(stream_id~) => @prefix.encode(stream_id, prefix=7, flags=0x80)
    Cancel(stream_id~) => @prefix.encode(stream_id, prefix=6, flags=0x40)
    Increment(increment~) => @prefix.encode(increment, prefix=6, flags=0x00)
  }
}

///|
/// Decode one decoder-stream instruction from the front of `input` (RFC 9204 §4.4).
/// Returns `(instruction, bytes-consumed)`, or `None` on a partial read. An Insert Count
/// Increment of 0 is refused here rather than left to the caller: §4.4.3 makes it a connection
/// error of type QPACK_DECODER_STREAM_ERROR, and no state makes a 0 mean anything.
pub fn Ack::decode(input : BytesView) -> (Ack, Int32)? raise Refused {
  if input.length() == 0 {
    return None
  }
  let b0 = input[0].to_int()
  if (b0 & 0x80) != 0 {
    match partial(input, 7) {
      Some((sid, c)) => Some((Section(stream_id=sid), c))
      None => None
    }
  } else if (b0 & 0x40) != 0 {
    match partial(input, 6) {
      Some((sid, c)) => Some((Cancel(stream_id=sid), c))
      None => None
    }
  } else {
    match partial(input, 6) {
      Some((inc, c)) =>
        if inc == 0 {
          raise Malformed(
            "an Insert Count Increment of 0 (RFC 9204 §4.4.3, QPACK_DECODER_STREAM_ERROR)",
          )
        } else {
          Some((Increment(increment=inc), c))
        }
      None => None
    }
  }
}

///|
pub extend Ack with Debug::{to_repr}

///|
pub extend Ack with Eq::{not_equal, equal}

///|
pub extend Change with Debug::{to_repr}

///|
pub extend Change with Eq::{not_equal, equal}
