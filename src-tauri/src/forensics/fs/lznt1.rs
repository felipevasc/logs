//! LZNT1, the compression of NTFS compressed files (4 KiB chunks, LZ77 tokens).

/// Decompresses a compression unit; stops at `limit` bytes or at the zero terminator.
pub fn decompress(input: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(limit);
    let mut p = 0;
    while p + 2 <= input.len() && out.len() < limit {
        let header = u16::from_le_bytes([input[p], input[p + 1]]);
        if header == 0 {
            break;
        }
        let size = (header & 0x0fff) as usize + 1;
        let compressed = header & 0x8000 != 0;
        p += 2;
        let end = (p + size).min(input.len());
        let chunk = &input[p..end];
        p = end;
        if !compressed {
            out.extend_from_slice(chunk);
            continue;
        }
        let start = out.len();
        let mut i = 0;
        'chunk: while i < chunk.len() {
            let flags = chunk[i];
            i += 1;
            for bit in 0..8 {
                if i >= chunk.len() {
                    break 'chunk;
                }
                if flags & (1 << bit) == 0 {
                    out.push(chunk[i]);
                    i += 1;
                } else {
                    if i + 1 >= chunk.len() {
                        break 'chunk;
                    }
                    let token = u16::from_le_bytes([chunk[i], chunk[i + 1]]) as usize;
                    i += 2;
                    let pos = out.len() - start;
                    if pos == 0 {
                        return Err("token LZNT1 sem dados anteriores".into());
                    }
                    let mut length_bits = 12usize;
                    let mut q = pos - 1;
                    while q >= 0x10 {
                        length_bits -= 1;
                        q >>= 1;
                    }
                    let offset = (token >> length_bits) + 1;
                    let length = (token & ((1 << length_bits) - 1)) + 3;
                    if offset > pos {
                        return Err("referência LZNT1 fora do bloco".into());
                    }
                    for _ in 0..length {
                        let b = out[out.len() - offset];
                        out.push(b);
                    }
                }
            }
        }
        // A compressed chunk that decodes short of 4 KiB is padded only when more chunks follow.
        let produced = out.len() - start;
        if produced < 4096 && p + 2 <= input.len() && u16::from_le_bytes([input[p], input[p + 1]]) != 0 {
            out.resize(start + 4096, 0);
        }
    }
    out.truncate(limit);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_and_back_reference() {
        // "abcabcabc": three literals then a back-reference (offset 3, length 6).
        // token: length_bits for pos 3 is 12 → offset-1=2 at bits 12.., length-3=3
        let token: u16 = (2 << 12) | 3;
        let mut chunk = vec![0b0000_1000u8, b'a', b'b', b'c'];
        chunk.extend_from_slice(&token.to_le_bytes());
        let header: u16 = 0xB000 | (chunk.len() as u16 - 1);
        let mut input = header.to_le_bytes().to_vec();
        input.extend_from_slice(&chunk);
        assert_eq!(decompress(&input, 100).unwrap(), b"abcabcabc");
    }
}
