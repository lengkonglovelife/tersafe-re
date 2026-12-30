//! Pure-Rust zero-dependency RFC 1950 (zlib) / RFC 1951 (DEFLATE) decompressor,
//! RC4 stream cipher, IEEE 802.3 CRC32, and RFC 1950 Adler-32 helper.

/// Default upper bound (256 MiB) guarding against malformed/bomb DEFLATE streams.
pub const DEFAULT_MAX_INFLATE_BYTES: usize = 256 * 1024 * 1024;

/// Standard RC4 stream cipher (returns transformed buffer).
pub fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut i = 0usize;
    j = 0;
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        let k = s[(s[i] as usize + s[j] as usize) & 0xFF];
        out.push(b ^ k);
    }
    out
}

/// Standard IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Standard RFC 1950 Adler-32 checksum (`MOD_ADLER = 65521`).
pub fn adler32_rfc1950(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    src: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn fill(&mut self, need: u32) {
        while self.bit_cnt < need && self.byte_pos < self.src.len() {
            self.bit_buf |= (self.src[self.byte_pos] as u64) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n);
        if self.bit_cnt < n {
            return Err("unexpected EOF in DEFLATE bitstream".into());
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    /// Exact number of input bytes consumed after aligning to the next byte boundary.
    fn consumed_aligned_bytes(&self) -> usize {
        let whole_buffered_bytes = (self.bit_cnt / 8) as usize;
        self.byte_pos.saturating_sub(whole_buffered_bytes)
    }

    fn read_aligned_bytes(&mut self, len: usize) -> Result<Vec<u8>, String> {
        self.align_byte();
        let buffered = (self.bit_cnt / 8) as usize;
        let avail = buffered.saturating_add(self.src.len().saturating_sub(self.byte_pos));
        if len > avail {
            return Err("unexpected EOF in uncompressed DEFLATE block".into());
        }
        let mut out = Vec::with_capacity(len);
        while self.bit_cnt >= 8 && out.len() < len {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
        }
        let rem = len - out.len();
        let end = self
            .byte_pos
            .checked_add(rem)
            .filter(|&e| e <= self.src.len())
            .ok_or_else(|| "unexpected EOF in uncompressed DEFLATE block".to_string())?;
        out.extend_from_slice(&self.src[self.byte_pos..end]);
        self.byte_pos = end;
        Ok(out)
    }
}

struct HuffTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize >= 16 {
                return Err("invalid Huffman code length > 15".into());
            }
            if l > 0 {
                counts[l as usize] = counts[l as usize].saturating_add(1);
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total = total.saturating_add(counts[bits]);
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = offsets[l as usize] as usize;
                offsets[l as usize] = offsets[l as usize].saturating_add(1);
                if let Some(slot) = symbols.get_mut(idx) {
                    *slot = sym as u16;
                }
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16usize {
            let bit = br.read_bits(1)? as i32;
            code |= bit;
            let count = self.counts[len] as i32;
            if code - count < first {
                let pos = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(pos)
                    .copied()
                    .ok_or_else(|| "Huffman symbol out of range".into());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid Huffman code in DEFLATE stream".into())
    }
}

fn fixed_trees() -> Result<(HuffTree, HuffTree), String> {
    let mut lit = [0u8; 288];
    lit[0..=143].fill(8);
    lit[144..=255].fill(9);
    lit[256..=279].fill(7);
    lit[280..=287].fill(8);
    let dist = [5u8; 32];
    Ok((
        HuffTree::from_lengths(&lit)?,
        HuffTree::from_lengths(&dist)?,
    ))
}

fn decode_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffTree, HuffTree), String> {
    let hlit = (br.read_bits(5)? as usize) + 257;
    let hdist = (br.read_bits(5)? as usize) + 1;
    let hclen = (br.read_bits(4)? as usize) + 4;
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut cl_lens = [0u8; 19];
    for &ord in ORDER.iter().take(hclen) {
        cl_lens[ord] = br.read_bits(3)? as u8;
    }
    let cl_tree = HuffTree::from_lengths(&cl_lens)?;
    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total.min(320));
    while lens.len() < total {
        let sym = cl_tree.decode(br)?;
        match sym {
            0..=15 => lens.push(sym as u8),
            16 => {
                let prev = *lens
                    .last()
                    .ok_or("repeat code 16 with no previous length")?;
                let rep = (br.read_bits(2)? as usize) + 3;
                for _ in 0..rep {
                    lens.push(prev);
                }
            }
            17 => {
                let rep = (br.read_bits(3)? as usize) + 3;
                lens.resize(lens.len() + rep, 0);
            }
            18 => {
                let rep = (br.read_bits(7)? as usize) + 11;
                lens.resize(lens.len() + rep, 0);
            }
            _ => return Err("invalid code-length symbol".into()),
        }
    }
    if lens.len() > total {
        lens.truncate(total);
    }
    let lit_tree = HuffTree::from_lengths(&lens[..hlit])?;
    let dist_slice = &lens[hlit..];
    let dist_tree = if dist_slice.iter().all(|&x| x == 0) {
        HuffTree::from_lengths(&[1])?
    } else {
        HuffTree::from_lengths(dist_slice)?
    };
    Ok((lit_tree, dist_tree))
}

fn inflate_raw_inner(input: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), String> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut br = BitReader::new(input);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let hdr = br.read_aligned_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err("DEFLATE stored block LEN/NLEN mismatch".into());
                }
                if out.len().saturating_add(len as usize) > max_out {
                    return Err(format!(
                        "DEFLATE stream exceeds maximum output limit ({} bytes)",
                        max_out
                    ));
                }
                let data = br.read_aligned_bytes(len as usize)?;
                out.extend_from_slice(&data);
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    decode_dynamic_trees(&mut br)?
                };
                loop {
                    let sym = lit_tree.decode(&mut br)? as usize;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(format!(
                                "DEFLATE stream exceeds maximum output limit ({} bytes)",
                                max_out
                            ));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let li = sym - 257;
                        let length = (LEN_BASE[li] as usize)
                            + (br.read_bits(LEN_EXTRA[li] as u32)? as usize);
                        if out.len().saturating_add(length) > max_out {
                            return Err(format!(
                                "DEFLATE stream exceeds maximum output limit ({} bytes)",
                                max_out
                            ));
                        }
                        let dsym = dist_tree.decode(&mut br)? as usize;
                        if dsym >= 30 {
                            return Err("invalid distance symbol".into());
                        }
                        let dist = (DIST_BASE[dsym] as usize)
                            + (br.read_bits(DIST_EXTRA[dsym] as u32)? as usize);
                        if dist == 0 || dist > out.len() {
                            return Err("distance back-reference out of bounds".into());
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    } else {
                        return Err("invalid literal/length symbol".into());
                    }
                }
            }
            _ => return Err("reserved DEFLATE block type 3".into()),
        }
        if bfinal != 0 {
            break;
        }
    }
    let consumed = br.consumed_aligned_bytes();
    Ok((out, consumed))
}

/// Decompress raw RFC 1951 DEFLATE stream with default 256 MiB output cap.
pub fn inflate_raw(input: &[u8]) -> Result<Vec<u8>, String> {
    inflate_raw_with_limit(input, DEFAULT_MAX_INFLATE_BYTES)
}

/// Decompress raw RFC 1951 DEFLATE stream with explicit output byte cap.
pub fn inflate_raw_with_limit(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    inflate_raw_inner(input, max_out).map(|(out, _)| out)
}

/// Decompress RFC 1950 zlib-wrapped stream (verifying CMF/FLG header & trailing big-endian Adler-32).
pub fn zlib_decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    zlib_decompress_with_limit(input, DEFAULT_MAX_INFLATE_BYTES)
}

/// Decompress RFC 1950 zlib-wrapped stream with explicit output byte cap and Adler-32 verification.
pub fn zlib_decompress_with_limit(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.len() < 6 {
        return Err("zlib stream too short".into());
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0F) != 8 {
        return Err(format!(
            "unsupported zlib compression method {}",
            cmf & 0x0F
        ));
    }
    if !((cmf as u16) << 8 | (flg as u16)).is_multiple_of(31) {
        return Err("zlib CMF/FLG header check failed".into());
    }
    let start = if (flg & 0x20) != 0 { 6 } else { 2 };
    if input.len() < start + 4 {
        return Err("zlib stream truncated".into());
    }
    let (out, consumed) = inflate_raw_inner(&input[start..], max_out)?;
    let trailer_pos = start
        .checked_add(consumed)
        .ok_or_else(|| "zlib stream offset overflow".to_string())?;
    let trailer = input
        .get(trailer_pos..trailer_pos.saturating_add(4))
        .ok_or_else(|| "zlib stream missing 4-byte Adler-32 trailer".to_string())?;
    let expected_adler = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let actual_adler = adler32_rfc1950(&out);
    if expected_adler != actual_adler {
        return Err(format!(
            "zlib Adler-32 checksum mismatch (expected 0x{:08x}, got 0x{:08x})",
            expected_adler, actual_adler
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ZLIB: [u8; 47] = [
        0x78, 0x9c, 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x28, 0x49, 0x2d, 0x2a, 0x4e, 0x4c, 0x4b,
        0xd5, 0x2d, 0x4a, 0x55, 0x28, 0x28, 0x2d, 0x4a, 0x55, 0x08, 0x2a, 0x2d, 0x2e, 0x51, 0xc8,
        0xcc, 0x4b, 0xcb, 0x49, 0x2c, 0x49, 0x55, 0x54, 0xf0, 0xa0, 0xa3, 0x1a, 0x00, 0xc2, 0x1e,
        0x33, 0xc1,
    ];

    #[test]
    fn test_zlib_hello_and_adler32_verification() {
        let dec = zlib_decompress(&SAMPLE_ZLIB).expect("zlib decompress ok");
        assert_eq!(
            String::from_utf8(dec).unwrap(),
            "Hello tersafe-re pure Rust inflate! ".repeat(4)
        );

        let mut corrupted = SAMPLE_ZLIB;
        corrupted[46] ^= 0x01;
        let err = zlib_decompress(&corrupted).unwrap_err();
        assert!(err.contains("Adler-32"), "unexpected error: {}", err);
    }

    #[test]
    fn test_inflate_output_cap_blocks_expansion_bomb() {
        let err = zlib_decompress_with_limit(&SAMPLE_ZLIB, 32).unwrap_err();
        assert!(err.contains("exceeds maximum output limit"), "got: {}", err);
    }

    #[test]
    fn test_rc4_roundtrip_and_crc32() {
        let k = b"37E9C161E2CF12DB";
        let pt = b"dex\n035\0 mutivmp payload";
        let ct = rc4_crypt(k, pt);
        assert_ne!(&ct[..], &pt[..]);
        let rt = rc4_crypt(k, &ct);
        assert_eq!(&rt[..], &pt[..]);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }
}
