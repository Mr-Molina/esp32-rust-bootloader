//! Pure-Rust RFC 6234 compliant SHA-256 implementation.
//!
//! Provides zero-external-dependency SHA-256 cryptographic digest computation.

/// Initial hash values (RFC 6234 Section 6.2).
const INITIAL_H: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (RFC 6234 Section 4.2).
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[inline(always)]
const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline(always)]
const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline(always)]
const fn sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline(always)]
const fn sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline(always)]
const fn s0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline(always)]
const fn s1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Computes SHA-256 blocks incrementally.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_len_bytes: u64,
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Constructs a new, blank [`Sha256`] hasher instance.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: INITIAL_H,
            buffer: [0u8; 64],
            buf_len: 0,
            total_len_bytes: 0,
        }
    }

    /// Feeds input bytes into the hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len_bytes = self.total_len_bytes.saturating_add(data.len() as u64);

        if self.buf_len > 0 {
            let needed = 64 - self.buf_len;
            if data.len() < needed {
                self.buffer[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buffer[self.buf_len..64].copy_from_slice(&data[..needed]);
            let block = self.buffer;
            self.transform(&block);
            self.buf_len = 0;
            data = &data[needed..];
        }

        while data.len() >= 64 {
            let chunk: &[u8; 64] = match data[..64].try_into() {
                Ok(c) => c,
                Err(_) => break,
            };
            self.transform(chunk);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn transform(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let offset = i * 4;
            *word = u32::from_be_bytes([
                block[offset],
                block[offset + 1],
                block[offset + 2],
                block[offset + 3],
            ]);
        }
        for i in 16..64 {
            w[i] = s1(w[i - 2])
                .wrapping_add(w[i - 7])
                .wrapping_add(s0(w[i - 15]))
                .wrapping_add(w[i - 16]);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for i in 0..64 {
            let t1 = h
                .wrapping_add(sigma1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = sigma0(a).wrapping_add(maj(a, b, c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn zeroize(&mut self) {
        for word in &mut self.state {
            // SAFETY: `word` is an exclusive, aligned, non-null reference to an
            // initialized `u32` owned by `self`.
            unsafe { core::ptr::write_volatile(word, 0) };
        }
        for byte in &mut self.buffer {
            // SAFETY: `byte` is an exclusive, aligned, non-null reference to an
            // initialized `u8` owned by `self`.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        // SAFETY: `&mut self.buf_len` is an exclusive, aligned, non-null
        // reference to an initialized `usize` owned by `self`.
        unsafe { core::ptr::write_volatile(&mut self.buf_len, 0) };
        // SAFETY: `&mut self.total_len_bytes` is an exclusive, aligned,
        // non-null reference to an initialized `u64` owned by `self`.
        unsafe { core::ptr::write_volatile(&mut self.total_len_bytes, 0) };
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Finalizes the hash and returns the 32-byte digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len_bytes.wrapping_mul(8);
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buffer[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buffer;
            self.transform(&block);
            self.buf_len = 0;
        }

        for b in &mut self.buffer[self.buf_len..56] {
            *b = 0;
        }
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        self.transform(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Convenience helper to compute digest of a byte slice.
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Convenience helper to compute lowercase hex string of digest.
    #[must_use]
    pub fn digest_hex(data: &[u8]) -> String {
        let digest = Self::digest(data);
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use core::fmt::Write;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6234_empty() {
        let digest = Sha256::digest(b"");
        assert_eq!(
            Sha256::digest_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(digest[0], 0xe3);
        assert_eq!(digest[31], 0x55);
    }

    #[test]
    fn test_rfc6234_abc() {
        assert_eq!(
            Sha256::digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_rfc6234_two_block_message() {
        let input = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            Sha256::digest_hex(input),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
    /// Deterministic test message: byte `i` is `(i * 7 + 3) mod 256`.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect()
    }

    /// Known-answer vectors for `pattern(len)`, precomputed with Python
    /// `hashlib.sha256(bytes((i*7+3)&0xff for i in range(n))).hexdigest()`.
    /// Lengths straddle every padding boundary (55/56: length field fits or
    /// spills, 63/64/65: block edge, 119/120: second-block boundary).
    const PATTERN_VECTORS: [(usize, &str); 9] = [
        (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            55,
            "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b",
        ),
        (
            56,
            "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27",
        ),
        (
            63,
            "81c80242132f230c3bd41b3e63bbcff16107339549214a99614ff26664625055",
        ),
        (
            64,
            "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241",
        ),
        (
            65,
            "aacca6ff74fdbb296d165a45cecfa04e5127bc008770fbbdd48006f2d2fae95e",
        ),
        (
            119,
            "9ce7368e4daf32341631b492e80359dc9f594b48453cd0dd5bf0b19279cc177e",
        ),
        (
            120,
            "7836b787757e95e58b3ca5aec90b1b004e8deba1e50e9675af9cabf1a13a04b5",
        ),
        (
            1000,
            "1e9bc38cbf860b9ec31918b065f9b52476c549a782e0e7990bed8ce3868d2371",
        ),
    ];

    fn hex(digest: [u8; 32]) -> String {
        use core::fmt::Write;
        let mut out = String::with_capacity(64);
        for byte in digest {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn test_padding_boundary_known_answers_one_shot() {
        for (len, expected) in PATTERN_VECTORS {
            assert_eq!(Sha256::digest_hex(&pattern(len)), expected, "len {len}");
        }
    }

    #[test]
    fn test_padding_boundary_known_answers_chunked_updates() {
        for chunk in [1usize, 3, 13, 55, 63, 64, 65, 127] {
            for (len, expected) in PATTERN_VECTORS {
                let msg = pattern(len);
                let mut hasher = Sha256::new();
                for part in msg.chunks(chunk) {
                    hasher.update(part);
                }
                assert_eq!(hex(hasher.finalize()), expected, "len {len} chunk {chunk}");
            }
        }
    }

    #[test]
    fn test_empty_updates_are_neutral() {
        let msg = pattern(120);
        let mut hasher = Sha256::new();
        hasher.update(&[]);
        hasher.update(&msg[..64]);
        hasher.update(&[]);
        hasher.update(&msg[64..]);
        hasher.update(&[]);
        assert_eq!(
            hex(hasher.finalize()),
            "7836b787757e95e58b3ca5aec90b1b004e8deba1e50e9675af9cabf1a13a04b5"
        );
    }

    #[test]
    fn test_fips180_one_million_a_streaming() {
        let block = [b'a'; 1000];
        let mut hasher = Sha256::new();
        for _ in 0..1000 {
            hasher.update(&block);
        }
        assert_eq!(
            hex(hasher.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn test_sha256_needs_drop_and_zeroizes_internal_state() {
        // Implementing Drop guarantees Sha256 is not Copy, preserving finalize(mut self)
        // move semantics and ensuring Drop runs on scope exit.
        assert!(core::mem::needs_drop::<Sha256>());

        let mut hasher = Sha256::new();
        hasher.update(b"sensitive-intermediate-input");
        let cloned = hasher.clone();
        assert_eq!(
            hex(cloned.finalize()),
            Sha256::digest_hex(b"sensitive-intermediate-input")
        );

        hasher.zeroize();
        assert_eq!(hasher.state, [0u32; 8]);
        assert_eq!(hasher.buffer, [0u8; 64]);
        assert_eq!(hasher.buf_len, 0);
        assert_eq!(hasher.total_len_bytes, 0);
    }
}
