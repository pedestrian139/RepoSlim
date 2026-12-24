//! Zero-`unsafe` RFC 8439 ChaCha20 CSPRNG stream seeded from OS entropy (`getrandom`).
//! Provides high-throughput deterministic-per-seed random byte buffers without heavy dependencies.

const BLOCK_BYTES: usize = 64;

/// RFC 8439 ChaCha20 byte stream generator.
/// On 32-bit block-counter wraparound, the 96-bit nonce is incremented so streams
/// larger than 256 GiB never repeat keystream bytes.
pub struct ChaCha20Stream {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    block: [u8; BLOCK_BYTES],
    block_pos: usize,
}

impl ChaCha20Stream {
    /// Seeds a new ChaCha20 stream using OS cryptographic entropy (`getrandom::fill`).
    pub fn from_os_entropy() -> Result<Self, String> {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut key).map_err(|e| format!("获取系统随机熵源失败（key）：{e}"))?;
        getrandom::fill(&mut nonce).map_err(|e| format!("获取系统随机熵源失败（nonce）：{e}"))?;
        Ok(Self::from_seed(key, nonce))
    }

    /// Creates a deterministic ChaCha20 stream from an explicit 256-bit key and 96-bit nonce.
    pub fn from_seed(key_bytes: [u8; 32], nonce_bytes: [u8; 12]) -> Self {
        let mut key = [0u32; 8];
        for (i, word) in key.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([
                key_bytes[off],
                key_bytes[off + 1],
                key_bytes[off + 2],
                key_bytes[off + 3],
            ]);
        }
        let nonce = [
            u32::from_le_bytes([nonce_bytes[0], nonce_bytes[1], nonce_bytes[2], nonce_bytes[3]]),
            u32::from_le_bytes([nonce_bytes[4], nonce_bytes[5], nonce_bytes[6], nonce_bytes[7]]),
            u32::from_le_bytes([nonce_bytes[8], nonce_bytes[9], nonce_bytes[10], nonce_bytes[11]]),
        ];
        Self {
            key,
            nonce,
            counter: 0,
            block: [0u8; BLOCK_BYTES],
            block_pos: BLOCK_BYTES,
        }
    }

    /// Fills `dst` with pseudorandom bytes from the ChaCha20 keystream.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut offset = 0usize;
        while offset < dst.len() {
            if self.block_pos >= BLOCK_BYTES {
                self.refill_block();
            }
            let avail = BLOCK_BYTES - self.block_pos;
            let take = avail.min(dst.len() - offset);
            dst[offset..offset + take]
                .copy_from_slice(&self.block[self.block_pos..self.block_pos + take]);
            self.block_pos += take;
            offset += take;
        }
    }

    fn refill_block(&mut self) {
        let mut state: [u32; 16] = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter,
            self.nonce[0],
            self.nonce[1],
            self.nonce[2],
        ];
        let initial = state;

        for _ in 0..10 {
            // Column rounds
            quarter_round(&mut state, 0, 4, 8, 12);
            quarter_round(&mut state, 1, 5, 9, 13);
            quarter_round(&mut state, 2, 6, 10, 14);
            quarter_round(&mut state, 3, 7, 11, 15);
            // Diagonal rounds
            quarter_round(&mut state, 0, 5, 10, 15);
            quarter_round(&mut state, 1, 6, 11, 12);
            quarter_round(&mut state, 2, 7, 8, 13);
            quarter_round(&mut state, 3, 4, 9, 14);
        }

        for i in 0..16 {
            let word = state[i].wrapping_add(initial[i]).to_le_bytes();
            let off = i * 4;
            self.block[off..off + 4].copy_from_slice(&word);
        }
        self.block_pos = 0;

        let (next_ctr, wrapped) = self.counter.overflowing_add(1);
        self.counter = next_ctr;
        if wrapped {
            let (n0, c0) = self.nonce[0].overflowing_add(1);
            self.nonce[0] = n0;
            if c0 {
                let (n1, c1) = self.nonce[1].overflowing_add(1);
                self.nonce[1] = n1;
                if c1 {
                    self.nonce[2] = self.nonce[2].wrapping_add(1);
                }
            }
        }
    }
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Generates a lowercase hexadecimal token of `2 * bytes_len` characters using OS entropy
/// (falling back to a mixed timestamp + atomic sequence only if OS RNG unexpectedly fails).
pub fn random_hex_token(bytes_len: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = vec![0u8; bytes_len.max(1)];
    if getrandom::fill(&mut buf).is_err() {
        let mut seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15)
            ^ (std::process::id() as u64).rotate_left(17);
        for byte in &mut buf {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (seed >> 56) as u8;
        }
    }
    let mut out = String::with_capacity(buf.len() * 2);
    for &b in &buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_section_2_3_2_test_vector_matches_first_block() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut stream = ChaCha20Stream::from_seed(key, nonce);
        // RFC 8439 Section 2.3.2 uses initial counter = 1.
        stream.counter = 1;
        let mut out = [0u8; 64];
        stream.fill_bytes(&mut out);
        assert_eq!(
            &out[..16],
            &[
                0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3,
                0x20, 0x71, 0xc4,
            ]
        );
    }

    #[test]
    fn fill_bytes_produces_non_constant_output_and_handles_partial_reads() {
        let mut s = ChaCha20Stream::from_os_entropy().unwrap();
        let mut a = [0u8; 137];
        let mut b = [0u8; 137];
        s.fill_bytes(&mut a);
        s.fill_bytes(&mut b);
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn counter_wrap_advances_nonce_instead_of_repeating() {
        let mut s = ChaCha20Stream::from_seed([7u8; 32], [3u8; 12]);
        s.counter = u32::MAX;
        let mut first = [0u8; 64];
        let mut second = [0u8; 64];
        s.fill_bytes(&mut first);
        // After filling `first` (block counter = u32::MAX), counter wraps to 0 and nonce increments.
        assert_eq!(s.counter, 0);
        assert_eq!(s.nonce[0], u32::from_le_bytes([3, 3, 3, 3]).wrapping_add(1));
        s.fill_bytes(&mut second);
        // After filling `second` (block counter = 0 on new nonce), counter advances to 1.
        assert_eq!(s.counter, 1);
        assert_ne!(first, second);
    }

    #[test]
    fn random_hex_token_returns_exact_lowercase_hex_length() {
        let tok = random_hex_token(4);
        assert_eq!(tok.len(), 8);
        assert!(tok.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }
}
