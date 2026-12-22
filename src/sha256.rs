//! Standard FIPS 180-4 SHA-256 implementation (zero external crates).
//!
//! Uses runtime-detected x86_64 SHA-NI hardware instructions (`sha` + `ssse3` + `sse4.1`)
//! when available on the host CPU (e.g., AMD Zen+ / Zen 3 / Intel Ice Lake+), with an
//! automatic bit-identical portable scalar fallback everywhere else.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const INIT_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Returns `true` when hardware x86_64 SHA-NI acceleration is supported on this CPU.
pub fn sha_ni_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
    use_sha_ni: bool,
}

impl Sha256 {
    pub fn new() -> Self {
        Self::with_sha_ni(sha_ni_supported())
    }

    /// Construct a scalar-only SHA-256 hasher (for benchmarking and differential testing).
    pub fn new_scalar() -> Self {
        Self::with_sha_ni(false)
    }

    fn with_sha_ni(use_sha_ni: bool) -> Self {
        Self {
            state: INIT_STATE,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
            use_sha_ni,
        }
    }

    /// Returns `true` if this hasher instance is using hardware SHA-NI.
    pub fn is_sha_ni(&self) -> bool {
        self.use_sha_ni
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress_blocks(&block);
                self.buf_len = 0;
            }
        }
        let full_bytes = data.len() & !63usize;
        if full_bytes > 0 {
            self.compress_blocks(&data[..full_bytes]);
            data = &data[full_bytes..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress_blocks(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress_blocks(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[inline]
    fn compress_blocks(&mut self, blocks: &[u8]) {
        debug_assert_eq!(blocks.len() % 64, 0);
        #[cfg(target_arch = "x86_64")]
        if self.use_sha_ni {
            // SAFETY: `self.use_sha_ni` is only `true` when runtime CPU feature detection
            // confirmed `sha`, `ssse3`, and `sse4.1` are present on this CPU.
            unsafe {
                compress_blocks_sha_ni(&mut self.state, blocks);
            }
            return;
        }
        for block in blocks.as_chunks::<64>().0 {
            compress_scalar(&mut self.state, block);
        }
    }
}

fn compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,ssse3,sse4.1")]
unsafe fn compress_blocks_sha_ni(state: &mut [u32; 8], blocks: &[u8]) {
    use core::arch::x86_64::*;

    // SAFETY: Caller verified `sha`, `ssse3`, and `sse4.1` CPU features via `sha_ni_supported()`,
    // and every pointer load reads strictly within 64-byte `chunks_exact(64)` slices.
    unsafe {
        let shuf_mask = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);

        // Pack state into XMM lanes:
        // state0 = [A, B, E, F] (lanes 3..0), state1 = [C, D, G, H] (lanes 3..0).
        let mut state0 = _mm_set_epi32(
            state[0] as i32,
            state[1] as i32,
            state[4] as i32,
            state[5] as i32,
        );
        let mut state1 = _mm_set_epi32(
            state[2] as i32,
            state[3] as i32,
            state[6] as i32,
            state[7] as i32,
        );

        #[inline(always)]
        unsafe fn rounds4(state0: &mut __m128i, state1: &mut __m128i, msg: __m128i, r: usize) {
            // SAFETY: Caller verified `sha`, `ssse3`, and `sse4.1` via `is_x86_feature_detected!`.
            unsafe {
                let k = _mm_set_epi32(
                    K[r + 3] as i32,
                    K[r + 2] as i32,
                    K[r + 1] as i32,
                    K[r] as i32,
                );
                let wk = _mm_add_epi32(msg, k);
                *state1 = _mm_sha256rnds2_epu32(*state1, *state0, wk);
                let wk_hi = _mm_shuffle_epi32::<0x0E>(wk);
                *state0 = _mm_sha256rnds2_epu32(*state0, *state1, wk_hi);
            }
        }

        #[inline(always)]
        unsafe fn next_msg(m0: __m128i, m1: __m128i, m2: __m128i, m3: __m128i) -> __m128i {
            // SAFETY: Caller verified `sha`, `ssse3`, and `sse4.1` via `is_x86_feature_detected!`.
            unsafe {
                let tmp = _mm_alignr_epi8::<4>(m3, m2);
                let part = _mm_add_epi32(_mm_sha256msg1_epu32(m0, m1), tmp);
                _mm_sha256msg2_epu32(part, m3)
            }
        }

        for chunk in blocks.as_chunks::<64>().0 {
            let ptr = chunk.as_ptr();
            let abef_save = state0;
            let cdgh_save = state1;

            let mut msg0 = _mm_shuffle_epi8(_mm_loadu_si128(ptr.cast::<__m128i>()), shuf_mask);
            let mut msg1 =
                _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(16).cast::<__m128i>()), shuf_mask);
            let mut msg2 =
                _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(32).cast::<__m128i>()), shuf_mask);
            let mut msg3 =
                _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(48).cast::<__m128i>()), shuf_mask);

            // Rounds 0..15
            rounds4(&mut state0, &mut state1, msg0, 0);
            rounds4(&mut state0, &mut state1, msg1, 4);
            rounds4(&mut state0, &mut state1, msg2, 8);
            rounds4(&mut state0, &mut state1, msg3, 12);

            // Rounds 16..31
            msg0 = next_msg(msg0, msg1, msg2, msg3);
            rounds4(&mut state0, &mut state1, msg0, 16);
            msg1 = next_msg(msg1, msg2, msg3, msg0);
            rounds4(&mut state0, &mut state1, msg1, 20);
            msg2 = next_msg(msg2, msg3, msg0, msg1);
            rounds4(&mut state0, &mut state1, msg2, 24);
            msg3 = next_msg(msg3, msg0, msg1, msg2);
            rounds4(&mut state0, &mut state1, msg3, 28);

            // Rounds 32..47
            msg0 = next_msg(msg0, msg1, msg2, msg3);
            rounds4(&mut state0, &mut state1, msg0, 32);
            msg1 = next_msg(msg1, msg2, msg3, msg0);
            rounds4(&mut state0, &mut state1, msg1, 36);
            msg2 = next_msg(msg2, msg3, msg0, msg1);
            rounds4(&mut state0, &mut state1, msg2, 40);
            msg3 = next_msg(msg3, msg0, msg1, msg2);
            rounds4(&mut state0, &mut state1, msg3, 44);

            // Rounds 48..63
            msg0 = next_msg(msg0, msg1, msg2, msg3);
            rounds4(&mut state0, &mut state1, msg0, 48);
            msg1 = next_msg(msg1, msg2, msg3, msg0);
            rounds4(&mut state0, &mut state1, msg1, 52);
            msg2 = next_msg(msg2, msg3, msg0, msg1);
            rounds4(&mut state0, &mut state1, msg2, 56);
            msg3 = next_msg(msg3, msg0, msg1, msg2);
            rounds4(&mut state0, &mut state1, msg3, 60);

            state0 = _mm_add_epi32(state0, abef_save);
            state1 = _mm_add_epi32(state1, cdgh_save);
        }

        state[0] = _mm_extract_epi32::<3>(state0) as u32;
        state[1] = _mm_extract_epi32::<2>(state0) as u32;
        state[2] = _mm_extract_epi32::<3>(state1) as u32;
        state[3] = _mm_extract_epi32::<2>(state1) as u32;
        state[4] = _mm_extract_epi32::<1>(state0) as u32;
        state[5] = _mm_extract_epi32::<0>(state0) as u32;
        state[6] = _mm_extract_epi32::<1>(state1) as u32;
        state[7] = _mm_extract_epi32::<0>(state1) as u32;
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn hex(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_hex(input: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(input);
        hex(&h.finalize())
    }

    fn hash_hex_scalar(input: &[u8]) -> String {
        let mut h = Sha256::new_scalar();
        h.update(input);
        hex(&h.finalize())
    }

    #[test]
    fn nist_fips_180_4_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for &(input, expect) in cases {
            assert_eq!(hash_hex(input), expect);
            assert_eq!(hash_hex_scalar(input), expect);
        }
    }

    #[test]
    fn sha_ni_matches_scalar_across_all_boundaries_and_chunking() {
        let lengths = [
            0usize, 1, 7, 31, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 191, 192, 256, 1023,
            4096, 65537, 262144,
        ];
        for &len in &lengths {
            let data: Vec<u8> = (0..len)
                .map(|i| ((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8)
                .collect();
            let hw_single = hash_hex(&data);
            let sw_single = hash_hex_scalar(&data);
            assert_eq!(hw_single, sw_single, "mismatch at len={len}");

            // Also verify streaming unaligned chunk boundaries (prime sizes 13, 37, 101).
            let mut hw_stream = Sha256::new();
            let mut sw_stream = Sha256::new_scalar();
            let mut pos = 0usize;
            for step in [13usize, 37, 101, 64, 19, 257].iter().cycle() {
                if pos >= data.len() {
                    break;
                }
                let end = (pos + *step).min(data.len());
                hw_stream.update(&data[pos..end]);
                sw_stream.update(&data[pos..end]);
                pos = end;
            }
            assert_eq!(hex(&hw_stream.finalize()), sw_single);
            assert_eq!(hex(&sw_stream.finalize()), sw_single);
        }
    }
}
