// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The EOS symbol index in the Huffman table (RFC 7541 §5.2).
let eos : Int32 = 256

///|
/// A node of the Huffman decoding trie: children reached by consuming a `0` or
/// `1` bit (`-1` when absent), and the terminal symbol (`-1` for internal nodes).
priv struct Node {
  mut zero : Int32
  mut one : Int32
  mut sym : Int32
}

///|
/// Build the prefix-code decoding trie once from `table`.
fn build() -> Array[Node] {
  let nodes : Array[Node] = [{ zero: -1, one: -1, sym: -1, }]
  for sym = 0; sym < table.length(); sym = sym + 1 {
    let (code, bits) = table[sym]
    let mut cur = 0
    for i = bits - 1; i >= 0; i = i - 1 {
      let bit = (code >> i) & 1
      let next = if bit == 0 { nodes[cur].zero } else { nodes[cur].one }
      let child = if next == -1 {
        nodes.push({ zero: -1, one: -1, sym: -1, })
        let idx = nodes.length() - 1
        if bit == 0 {
          nodes[cur].zero = idx
        } else {
          nodes[cur].one = idx
        }
        idx
      } else {
        next
      }
      cur = child
    }
    nodes[cur].sym = sym
  }
  nodes
}

///|
let trie : Array[Node] = build()

///|
/// Huffman-encode `input` (RFC 7541 §5.2): each octet becomes its code, and the
/// final partial octet is padded with the most-significant bits of the EOS code
/// (all ones). The inverse of `decode` for valid inputs.
pub fn encode(input : BytesView) -> Bytes {
  let out = Buffer()
  let mut acc : UInt64 = 0
  let mut nbits = 0
  for i = 0; i < input.length(); i = i + 1 {
    let (code, bits) = table[input[i].to_int()]
    acc = (acc << bits) | code.to_uint64()
    nbits = nbits + bits
    while nbits >= 8 {
      nbits = nbits - 8
      out.write_byte(((acc >> nbits) & 0xFF).to_int().to_byte())
    }
  }
  if nbits > 0 {
    let pad = 8 - nbits
    acc = (acc << pad) | ((1 << pad) - 1).to_uint64()
    out.write_byte((acc & 0xFF).to_int().to_byte())
  }
  out.to_bytes()
}

///|
/// The number of octets `input` occupies when Huffman-encoded, without building
/// the output — used to choose the shorter of raw vs. Huffman string literals.
pub fn size(input : BytesView) -> Int32 {
  let mut bits = 0
  for i = 0; i < input.length(); i = i + 1 {
    bits = bits + table[input[i].to_int()].1
  }
  (bits + 7) / 8
}

///|
/// Huffman-decode `input` (RFC 7541 §5.2). Raises `HuffmanError` if the input
/// contains the EOS symbol, if the trailing padding is not a run of fewer than 8
/// one-bits, or if the bit stream leaves the code space. The inverse of
/// `encode`.
pub fn decode(input : BytesView) -> Bytes raise Refused {
  let out = Buffer()
  let mut node = 0
  let mut since = 0
  let mut all_ones = true
  for i = 0; i < input.length(); i = i + 1 {
    let octet = input[i].to_int()
    for b = 7; b >= 0; b = b - 1 {
      let bit = (octet >> b) & 1
      since = since + 1
      if bit == 0 {
        all_ones = false
      }
      node = if bit == 0 { trie[node].zero } else { trie[node].one }
      if node == -1 {
        raise Malformed("the bits leave the code space")
      }
      let sym = trie[node].sym
      if sym >= 0 {
        if sym == eos {
          raise Eos
        }
        out.write_byte(sym.to_byte())
        node = 0
        since = 0
        all_ones = true
      }
    }
  }
  if node != 0 {
    if since >= 8 {
      raise Padding("more than seven bits")
    }
    if !all_ones {
      raise Padding("not a run of ones")
    }
  }
  out.to_bytes()
}
