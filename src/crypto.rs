//! Pure-Rust, zero-dependency RFC 8439 ChaCha20-Poly1305 AEAD and RAM-hardened
//! ephemeral key management (`MADV_DONTDUMP`, `write_volatile` zeroization, and
//! `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` cryptographic shredding).

use crate::{
    MappedMemfd, create_memfd, getrandom_bytes, mmap_anon_dontdump, munmap_raw, shred_memfd,
};
use core::hint::black_box;
use core::ptr::write_volatile;
use core::sync::atomic::{Ordering, compiler_fence};
use std::fs::File;
use std::io;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_RECORD_LEN: usize = KEY_LEN + NONCE_LEN;
/// Size of the dedicated unsealed ephemeral key-memfd (1 page = 4 KiB).
pub const KEY_MEMFD_LEN: u64 = 4096;
/// Dedicated 64-bit LUO preservation token for the unsealed ephemeral key-memfd.
pub const TOKEN_EPHEMERAL_KEY: u64 = 0xFFFF_FFFF_FFFF_FFFE;
/// Overhead per chunked AEAD frame: `u32` LE chunk length + 16-byte Poly1305 tag.
pub const AEAD_FRAME_OVERHEAD: u64 = 4 + TAG_LEN as u64;

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Overwrite every byte of `buf` with zeros using volatile writes and a `SeqCst`
/// compiler fence so dead-store elimination cannot elide secret wiping.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: `slot` is a valid, uniquely borrowed mutable byte inside `buf`.
        unsafe { write_volatile(slot, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time equality comparison for 16-byte Poly1305 authentication tags.
pub fn ct_eq_16(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..TAG_LEN {
        diff |= a[i] ^ b[i];
    }
    black_box(diff) == 0
}

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

/// RFC 8439 §2.3 ChaCha20 64-byte block function.
pub fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0..4].copy_from_slice(&CHACHA_CONSTANTS);
    for i in 0..8 {
        initial[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }

    let mut state = initial;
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

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = state[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// RFC 8439 §2.4 ChaCha20 XOR stream cipher in place.
///
/// Panics if `data` would overflow the 32-bit block counter from `initial_counter`.
pub fn chacha20_xor(
    key: &[u8; KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) {
    let mut counter = initial_counter;
    let mut offset = 0usize;
    let mut first = true;
    while offset < data.len() {
        if !first {
            counter = counter
                .checked_add(1)
                .expect("ChaCha20 32-bit block counter overflow");
        }
        first = false;
        let mut block = chacha20_block(key, counter, nonce);
        let take = (data.len() - offset).min(64);
        for i in 0..take {
            data[offset + i] ^= block[i];
        }
        zeroize_bytes(&mut block);
        offset += take;
    }
}

/// Streaming constant-time RFC 8439 §2.5 Poly1305 authenticator (5x26-bit limbs).
pub struct Poly1305 {
    r: [u64; 5],
    s: [u64; 4],
    pad: u128,
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    pub fn new(otk: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&otk[0..16]);
        // RFC 8439 §2.5 clamping
        r_bytes[3] &= 0x0f;
        r_bytes[7] &= 0x0f;
        r_bytes[11] &= 0x0f;
        r_bytes[15] &= 0x0f;
        r_bytes[4] &= 0xfc;
        r_bytes[8] &= 0xfc;
        r_bytes[12] &= 0xfc;

        let r_u128 = u128::from_le_bytes(r_bytes);
        let r = [
            (r_u128 as u64) & 0x03ff_ffff,
            ((r_u128 >> 26) as u64) & 0x03ff_ffff,
            ((r_u128 >> 52) as u64) & 0x03ff_ffff,
            ((r_u128 >> 78) as u64) & 0x03ff_ffff,
            ((r_u128 >> 104) as u64) & 0x03ff_ffff,
        ];
        let s = [r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
        let pad = u128::from_le_bytes(otk[16..32].try_into().unwrap());
        zeroize_bytes(&mut r_bytes);
        Self {
            r,
            s,
            pad,
            h: [0u64; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let blk = self.buf;
                self.compress_block(&blk);
                self.buf_len = 0;
            }
        }
        let full = data.len() & !15usize;
        for chunk in data[..full].as_chunks::<16>().0 {
            self.compress_block(chunk);
        }
        let rem = &data[full..];
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn compress_block(&mut self, block: &[u8]) {
        debug_assert!(!block.is_empty() && block.len() <= 16);
        let mut padded = [0u8; 17];
        padded[..block.len()].copy_from_slice(block);
        padded[block.len()] = 1;
        let lo = u128::from_le_bytes(padded[0..16].try_into().unwrap());
        let hi = padded[16] as u64;

        let h0 = (self.h[0] + ((lo as u64) & 0x03ff_ffff)) as u128;
        let h1 = (self.h[1] + (((lo >> 26) as u64) & 0x03ff_ffff)) as u128;
        let h2 = (self.h[2] + (((lo >> 52) as u64) & 0x03ff_ffff)) as u128;
        let h3 = (self.h[3] + (((lo >> 78) as u64) & 0x03ff_ffff)) as u128;
        let h4 = (self.h[4] + ((((lo >> 104) as u64) & 0x03ff_ffff) | (hi << 24))) as u128;

        let [r0, r1, r2, r3, r4] = self.r.map(u128::from);
        let [s1, s2, s3, s4] = self.s.map(u128::from);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        self.h[0] = (d0 & 0x03ff_ffff) as u64;
        d1 += c;
        c = d1 >> 26;
        self.h[1] = (d1 & 0x03ff_ffff) as u64;
        d2 += c;
        c = d2 >> 26;
        self.h[2] = (d2 & 0x03ff_ffff) as u64;
        d3 += c;
        c = d3 >> 26;
        self.h[3] = (d3 & 0x03ff_ffff) as u64;
        d4 += c;
        c = d4 >> 26;
        self.h[4] = (d4 & 0x03ff_ffff) as u64;
        self.h[0] += (c as u64) * 5;
        let c2 = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c2;
    }

    pub fn finalize(mut self) -> [u8; TAG_LEN] {
        if self.buf_len > 0 {
            let mut rem = [0u8; 16];
            let n = self.buf_len;
            rem[..n].copy_from_slice(&self.buf[..n]);
            self.compress_block(&rem[..n]);
            zeroize_bytes(&mut rem);
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
        // Propagate any final 1-bit carry out of h1 so every limb is strictly < 2^26.
        c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;

        // Constant-time conditional subtraction of p = 2^130 - 5:
        // g = h + 5 - 2^130; top bit of g4 is 0 iff h >= 2^130 - 5.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let acc = (h0 as u128)
            | ((h1 as u128) << 26)
            | ((h2 as u128) << 52)
            | ((h3 as u128) << 78)
            | ((h4 as u128) << 104);
        let tag = acc.wrapping_add(self.pad).to_le_bytes();

        zeroize_bytes(&mut self.buf);
        self.h = [0; 5];
        self.r = [0; 5];
        self.s = [0; 4];
        self.pad = 0;
        tag
    }
}

/// One-shot RFC 8439 §2.5 Poly1305 MAC.
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; TAG_LEN] {
    let mut mac = Poly1305::new(otk);
    mac.update(msg);
    mac.finalize()
}

fn poly1305_pad16(mac: &mut Poly1305, len: usize) {
    let rem = len & 15;
    if rem != 0 {
        let zeros = [0u8; 16];
        mac.update(&zeros[..16 - rem]);
    }
}

fn compute_aead_tag(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; TAG_LEN] {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    zeroize_bytes(&mut block0);

    let mut mac = Poly1305::new(&otk);
    zeroize_bytes(&mut otk);

    mac.update(aad);
    poly1305_pad16(&mut mac, aad.len());
    mac.update(ciphertext);
    poly1305_pad16(&mut mac, ciphertext.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

/// RFC 8439 §2.8 `AEAD_CHACHA20_POLY1305` in-place encryption returning the 16-byte tag.
pub fn aead_encrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    chacha20_xor(key, 1, nonce, buf);
    compute_aead_tag(key, nonce, aad, buf)
}

/// RFC 8439 §2.8 `AEAD_CHACHA20_POLY1305` in-place authenticated decryption.
///
/// Verifies the 16-byte tag in constant time BEFORE decrypting; on mismatch, returns
/// `false` without exposing plaintext.
pub fn aead_decrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    expected_tag: &[u8; TAG_LEN],
) -> bool {
    let computed = compute_aead_tag(key, nonce, aad, buf);
    if !ct_eq_16(&computed, expected_tag) {
        return false;
    }
    chacha20_xor(key, 1, nonce, buf);
    true
}

/// Derive a unique 96-bit per-chunk nonce from `base_nonce`, `entry_idx`, and monotonic
/// `chunk_counter`. For single-entry streams (`entry_idx == 0`), bytes `[0..4]` equal
/// `base_nonce[0..4]` and bytes `[4..12]` are `base_nonce[4..12] ^ chunk_counter_le`.
pub fn derive_chunk_nonce(
    base_nonce: &[u8; NONCE_LEN],
    entry_idx: u32,
    chunk_counter: u64,
) -> [u8; NONCE_LEN] {
    let mut out = *base_nonce;
    let e = entry_idx.to_le_bytes();
    for i in 0..4 {
        out[i] ^= e[i];
    }
    let c = chunk_counter.to_le_bytes();
    for i in 0..8 {
        out[4 + i] ^= c[i];
    }
    out
}

/// Construct the 26-byte AAD binding each AEAD chunk frame to its exact archive entry,
/// monotonic chunk counter, and finality flag (`is_final`).
pub fn build_chunk_aad(entry_idx: u32, chunk_counter: u64, is_final: bool) -> [u8; 26] {
    let mut aad = [0u8; 26];
    aad[0..13].copy_from_slice(b"LUOPACK1-AEAD");
    aad[13..17].copy_from_slice(&entry_idx.to_le_bytes());
    aad[17..25].copy_from_slice(&chunk_counter.to_le_bytes());
    aad[25] = u8::from(is_final);
    aad
}

/// Ephemeral 44-byte AEAD key record (`[key: 32][base_nonce: 12]`) held inside a
/// dedicated `MAP_PRIVATE | MAP_ANONYMOUS` page excluded from core dumps via
/// `madvise(MADV_DONTDUMP)` and zeroized via `write_volatile` on drop.
pub struct EphemeralKeyRecord {
    ptr: *mut u8,
    map_len: usize,
}

impl EphemeralKeyRecord {
    fn alloc_empty() -> io::Result<Self> {
        let (ptr, map_len) = mmap_anon_dontdump(KEY_RECORD_LEN)?;
        Ok(Self { ptr, map_len })
    }

    /// Generate a fresh cryptographic 32-byte key + 12-byte base nonce via `getrandom(2)`.
    pub fn generate() -> io::Result<Self> {
        let mut rec = Self::alloc_empty()?;
        getrandom_bytes(rec.record_mut())?;
        Ok(rec)
    }

    /// Copy a raw 44-byte key record into an `MADV_DONTDUMP` page.
    pub fn from_bytes(bytes: &[u8; KEY_RECORD_LEN]) -> io::Result<Self> {
        let mut rec = Self::alloc_empty()?;
        rec.record_mut().copy_from_slice(bytes);
        Ok(rec)
    }

    fn record_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a live anonymous mapping of `self.map_len >= KEY_RECORD_LEN`.
        unsafe { core::slice::from_raw_parts(self.ptr, KEY_RECORD_LEN) }
    }

    fn record_mut(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to a live RW anonymous mapping uniquely owned by `self`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, KEY_RECORD_LEN) }
    }

    pub fn key(&self) -> &[u8; KEY_LEN] {
        self.record_slice()[..KEY_LEN].try_into().unwrap()
    }

    pub fn base_nonce(&self) -> &[u8; NONCE_LEN] {
        self.record_slice()[KEY_LEN..KEY_RECORD_LEN]
            .try_into()
            .unwrap()
    }

    /// Create an **unsealed** 4 KiB key-memfd containing the 44-byte key record so it can
    /// be preserved under `TOKEN_EPHEMERAL_KEY` and cryptographically shredded immediately
    /// after `LIVEUPDATE_SESSION_FINISH` on restore.
    pub fn write_to_new_memfd(&self, name: &str) -> io::Result<File> {
        let mfd = create_memfd(name)?;
        mfd.set_len(KEY_MEMFD_LEN)?;
        // SAFETY: Newly created private memfd sized to `KEY_MEMFD_LEN`, sole active mapping.
        let mut map = unsafe { MappedMemfd::map(&mfd, 0, KEY_MEMFD_LEN as usize, true) }?;
        let _ = map.madvise_dontdump();
        let slice = map.as_mut_slice().expect("rw key memfd map");
        slice.fill(0);
        slice[..KEY_RECORD_LEN].copy_from_slice(self.record_slice());
        drop(map);
        Ok(mfd)
    }

    /// Read a 44-byte key record from a retrieved 4 KiB key-memfd into an `MADV_DONTDUMP` page.
    pub fn read_from_memfd(file: &File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        if len != KEY_MEMFD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ephemeral key memfd size mismatch: actual={len} expected={KEY_MEMFD_LEN}"),
            ));
        }
        let mut rec = Self::alloc_empty()?;
        // SAFETY: Retrieved key-memfd has verified length `KEY_MEMFD_LEN` and is uniquely owned here.
        let map = unsafe { MappedMemfd::map(file, 0, KEY_MEMFD_LEN as usize, false) }?;
        let _ = map.madvise_dontdump();
        rec.record_mut()
            .copy_from_slice(&map.as_slice()[..KEY_RECORD_LEN]);
        drop(map);
        Ok(rec)
    }
}

impl Drop for EphemeralKeyRecord {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is a live RW anonymous mapping of `self.map_len` bytes owned by `self`.
        unsafe {
            let full = core::slice::from_raw_parts_mut(self.ptr, self.map_len);
            zeroize_bytes(full);
            munmap_raw(self.ptr, self.map_len);
        }
    }
}

/// Immediately cryptographically shred an unsealed key-memfd: overwrites all bytes via
/// `write_volatile(0)` (under `MADV_DONTDUMP`), then releases the backing shmem pages via
/// `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`.
pub fn shred_key_memfd(file: &File) -> io::Result<()> {
    shred_memfd(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8439_section_2_3_2_chacha20_block_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let got = chacha20_block(&key, 1, &nonce);
        let expect = decode_hex(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
        );
        assert_eq!(got.as_slice(), expect.as_slice());
    }

    #[test]
    fn rfc8439_section_2_4_2_chacha20_encryption_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expect = decode_hex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42874d",
        );
        let mut buf = plaintext.to_vec();
        chacha20_xor(&key, 1, &nonce, &mut buf);
        assert_eq!(buf, expect);
        chacha20_xor(&key, 1, &nonce, &mut buf);
        assert_eq!(buf, plaintext);
    }

    #[test]
    fn rfc8439_section_2_5_2_poly1305_vector() {
        let key: [u8; 32] =
            decode_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .unwrap();
        let msg = b"Cryptographic Forum Research Group";
        let expect = decode_hex("a8061dc1305136c6c22b8baf0c0127a9");
        assert_eq!(poly1305_mac(&key, msg).as_slice(), expect.as_slice());

        // Also verify byte-by-byte streaming produces the exact same tag.
        let mut stream = Poly1305::new(&key);
        for &b in msg {
            stream.update(&[b]);
        }
        assert_eq!(stream.finalize().as_slice(), expect.as_slice());
    }

    #[test]
    fn rfc8439_section_2_8_2_aead_vector_and_bitflip_rejection() {
        let key: [u8; 32] =
            decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = decode_hex("070000004041424344454647").try_into().unwrap();
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expect_ct = decode_hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let expect_tag: [u8; 16] = decode_hex("1ae10b594f09e26a7e902ecbd0600691")
            .try_into()
            .unwrap();

        let mut buf = plaintext.to_vec();
        let tag = aead_encrypt_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(buf, expect_ct);
        assert_eq!(tag, expect_tag);

        // Valid decrypt restores exact plaintext.
        let mut dec = buf.clone();
        assert!(aead_decrypt_in_place(&key, &nonce, &aad, &mut dec, &tag));
        assert_eq!(dec, plaintext);

        // 1-bit flip in ciphertext -> rejected, buffer untouched.
        let mut bad_ct = buf.clone();
        bad_ct[17] ^= 0x01;
        let snapshot = bad_ct.clone();
        assert!(!aead_decrypt_in_place(
            &key,
            &nonce,
            &aad,
            &mut bad_ct,
            &tag
        ));
        assert_eq!(bad_ct, snapshot);

        // 1-bit flip in tag -> rejected.
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        let mut ct_copy = buf.clone();
        assert!(!aead_decrypt_in_place(
            &key,
            &nonce,
            &aad,
            &mut ct_copy,
            &bad_tag
        ));

        // 1-bit flip in AAD -> rejected.
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0x01;
        assert!(!aead_decrypt_in_place(
            &key,
            &nonce,
            &bad_aad,
            &mut ct_copy,
            &tag
        ));

        // 1-bit flip in nonce -> rejected.
        let mut bad_nonce = nonce;
        bad_nonce[11] ^= 0x01;
        assert!(!aead_decrypt_in_place(
            &key,
            &bad_nonce,
            &aad,
            &mut ct_copy,
            &tag
        ));

        // 1-bit flip in key -> rejected.
        let mut bad_key = key;
        bad_key[0] ^= 0x01;
        assert!(!aead_decrypt_in_place(
            &bad_key,
            &nonce,
            &aad,
            &mut ct_copy,
            &tag
        ));
    }

    #[test]
    fn poly1305_handles_near_modulus_reduction_and_empty_input() {
        // Key with r = 1 (after clamping) and s = 0; message = 2^130 - 5 (as 16x 0xff + high bit 1
        // gives 2^128 + (2^128 - 1) = 2^129 - 1, then multiple blocks push accumulator past p).
        let mut otk = [0u8; 32];
        otk[0] = 1;
        // Empty message: h = 0, tag = s = 0.
        assert_eq!(poly1305_mac(&otk, b""), [0u8; 16]);
        // Two all-0xff blocks with r=1:
        // Block 1: h = 2^129 - 1
        // Block 2: h = 2*(2^129 - 1) = 2^130 - 2 = 3 (mod 2^130 - 5)!
        let msg = [0xffu8; 32];
        let tag = poly1305_mac(&otk, &msg);
        let mut expect = [0u8; 16];
        expect[0] = 3;
        assert_eq!(tag, expect);
    }

    #[test]
    fn ephemeral_key_memfd_roundtrip_and_cryptographic_shredding() {
        let rec = EphemeralKeyRecord::generate().expect("generate ephemeral key");
        // 44 bytes from getrandom must not be all zeros (probability 2^-352).
        assert!(rec.key().iter().any(|&b| b != 0));
        assert!(rec.base_nonce().iter().any(|&b| b != 0));

        let mut kmfd = rec
            .write_to_new_memfd("luo-key-shred-test")
            .expect("write key memfd");
        assert_eq!(kmfd.metadata().unwrap().len(), KEY_MEMFD_LEN);
        assert!(
            kmfd.metadata().unwrap().blocks() > 0,
            "key memfd should have allocated shmem page before shredding"
        );

        let loaded = EphemeralKeyRecord::read_from_memfd(&kmfd).expect("read key memfd");
        assert_eq!(loaded.key(), rec.key());
        assert_eq!(loaded.base_nonce(), rec.base_nonce());

        // Cryptographically shred key-memfd: volatile zeros + FALLOC_FL_PUNCH_HOLE.
        shred_key_memfd(&kmfd).expect("shred key memfd");
        assert_eq!(
            kmfd.metadata().unwrap().blocks(),
            0,
            "hole-punched key-memfd must have 0 allocated blocks"
        );
        assert_eq!(
            kmfd.metadata().unwrap().len(),
            KEY_MEMFD_LEN,
            "FALLOC_FL_KEEP_SIZE keeps nominal size while freeing pages"
        );
        kmfd.seek(SeekFrom::Start(0)).unwrap();
        let mut readback = vec![0xAAu8; KEY_MEMFD_LEN as usize];
        kmfd.read_exact(&mut readback).unwrap();
        assert!(readback.iter().all(|&b| b == 0));
    }
}
