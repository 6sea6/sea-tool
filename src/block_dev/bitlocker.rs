//! Pure-Rust read-only BitLocker Drive Encryption (`-FVE-FS-`) virtual block device layer.
//!
//! Supports:
//! - Volume header & FVE v1/v2 metadata block parsing (`libbde`-compatible layout)
//! - 48-digit Recovery Password validation & 1,048,576-round SHA-256 stretch KDF
//! - Direct FVEK hex unlock (32-byte or 64-byte)
//! - RFC 3610 AES-256-CCM key unwrapping (with constant-time MAC verification)
//! - Sector decryption for IEEE P1619 AES-XTS-128/256, AES-CBC-128/256, and AES-CBC + Elephant Diffuser
//! - Restoring the backed-up encrypted original boot sector(s) (FVE entry `0x0007` / block header backup)
//! - Process-local non-persisted `BitLockerKeyRing` & `BLKR` extent wrapper codec

use crate::block_dev::LruMap;
use crate::types::{BitLockerCredential, BitLockerUnlockSpec, ContainerInfo, VirtualBlockDevice};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use subtle::ConstantTimeEq;

pub const BLKR_EXTENT_MAGIC: &[u8; 4] = b"BLKR";
const BITLOCKER_SECTOR_CACHE_CAP: usize = 512;
const FVE_SIGNATURE: &[u8; 8] = b"-FVE-FS-";
const RECOVERY_STRETCH_ROUNDS: usize = 1_048_576;

// ============================================================================
// Pure-Rust FIPS-197 AES-128 / AES-256
// ============================================================================

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

#[derive(Clone)]
pub(crate) struct AesCipher {
    nr: usize,
    round_keys: [[u8; 16]; 15],
}

impl AesCipher {
    pub(crate) fn new_128(key: &[u8; 16]) -> Self {
        Self::expand(key, 4, 10)
    }

    pub(crate) fn new_256(key: &[u8; 32]) -> Self {
        Self::expand(key, 8, 14)
    }

    fn expand(key: &[u8], nk: usize, nr: usize) -> Self {
        let total_words = 4 * (nr + 1);
        let mut w = [[0u8; 4]; 60];
        for i in 0..nk {
            w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[i / nk],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    SBOX[temp[0] as usize],
                    SBOX[temp[1] as usize],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                ];
            }
            for k in 0..4 {
                w[i][k] = w[i - nk][k] ^ temp[k];
            }
        }
        let mut round_keys = [[0u8; 16]; 15];
        for r in 0..=nr {
            for c in 0..4 {
                round_keys[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Self { nr, round_keys }
    }

    pub(crate) fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        for r in 1..self.nr {
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            // ShiftRows (column-major: row r at col c is s[c*4 + r])
            let t1 = s[1];
            s[1] = s[5];
            s[5] = s[9];
            s[9] = s[13];
            s[13] = t1;
            let (t2, t6) = (s[2], s[6]);
            s[2] = s[10];
            s[6] = s[14];
            s[10] = t2;
            s[14] = t6;
            let t3 = s[15];
            s[15] = s[11];
            s[11] = s[7];
            s[7] = s[3];
            s[3] = t3;

            // MixColumns
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let xor_all = a0 ^ a1 ^ a2 ^ a3;
                s[i] = a0 ^ xor_all ^ xtime(a0 ^ a1);
                s[i + 1] = a1 ^ xor_all ^ xtime(a1 ^ a2);
                s[i + 2] = a2 ^ xor_all ^ xtime(a2 ^ a3);
                s[i + 3] = a3 ^ xor_all ^ xtime(a3 ^ a0);
            }
            for i in 0..16 {
                s[i] ^= self.round_keys[r][i];
            }
        }
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        let t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;
        let (t2, t6) = (s[2], s[6]);
        s[2] = s[10];
        s[6] = s[14];
        s[10] = t2;
        s[14] = t6;
        let t3 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t3;
        for i in 0..16 {
            s[i] ^= self.round_keys[self.nr][i];
        }
        s
    }

    pub(crate) fn decrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[self.nr][i];
        }
        for r in (1..self.nr).rev() {
            // InvShiftRows
            let t1 = s[13];
            s[13] = s[9];
            s[9] = s[5];
            s[5] = s[1];
            s[1] = t1;
            let (t2, t6) = (s[2], s[6]);
            s[2] = s[10];
            s[6] = s[14];
            s[10] = t2;
            s[14] = t6;
            let t3 = s[3];
            s[3] = s[7];
            s[7] = s[11];
            s[11] = s[15];
            s[15] = t3;

            for b in &mut s {
                *b = INV_SBOX[*b as usize];
            }
            for i in 0..16 {
                s[i] ^= self.round_keys[r][i];
            }
            // InvMixColumns
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
                s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
                s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
                s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
            }
        }
        let t1 = s[13];
        s[13] = s[9];
        s[9] = s[5];
        s[5] = s[1];
        s[1] = t1;
        let (t2, t6) = (s[2], s[6]);
        s[2] = s[10];
        s[6] = s[14];
        s[10] = t2;
        s[14] = t6;
        let t3 = s[3];
        s[3] = s[7];
        s[7] = s[11];
        s[11] = s[15];
        s[15] = t3;
        for b in &mut s {
            *b = INV_SBOX[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        s
    }
}

// ============================================================================
// RFC 3610 AES-256-CCM (12-byte Nonce, 16-byte Tag, 0 AAD)
// ============================================================================

fn ccm_cbc_mac(cipher: &AesCipher, nonce: &[u8; 12], plaintext: &[u8]) -> [u8; 16] {
    // L = 15 - 12 = 3 => L' = 2; M = 16 => M' = 7; Adata = 0 => 0x3A
    let mut b0 = [0u8; 16];
    b0[0] = 0x3A;
    b0[1..13].copy_from_slice(nonce);
    let len = plaintext.len();
    b0[13] = ((len >> 16) & 0xFF) as u8;
    b0[14] = ((len >> 8) & 0xFF) as u8;
    b0[15] = (len & 0xFF) as u8;

    let mut x = cipher.encrypt_block(&b0);
    for chunk in plaintext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        x = cipher.encrypt_block(&x);
    }
    x
}

fn ccm_ctr_block(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
    let mut ctr = [0u8; 16];
    ctr[0] = 0x02; // L' = 2
    ctr[1..13].copy_from_slice(nonce);
    ctr[13] = ((counter >> 16) & 0xFF) as u8;
    ctr[14] = ((counter >> 8) & 0xFF) as u8;
    ctr[15] = (counter & 0xFF) as u8;
    ctr
}

#[cfg(test)]
pub(crate) fn aes256_ccm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let cipher = AesCipher::new_256(key);
    let raw_mac = ccm_cbc_mac(&cipher, nonce, plaintext);
    let s0 = cipher.encrypt_block(&ccm_ctr_block(nonce, 0));
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = raw_mac[i] ^ s0[i];
    }
    let mut out = vec![0u8; plaintext.len()];
    for (idx, chunk) in plaintext.chunks(16).enumerate() {
        let ks = cipher.encrypt_block(&ccm_ctr_block(nonce, (idx + 1) as u32));
        for (j, &b) in chunk.iter().enumerate() {
            out[idx * 16 + j] = b ^ ks[j];
        }
    }
    (out, tag)
}

pub(crate) fn aes256_ccm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    expected_tag: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = AesCipher::new_256(key);
    let mut plaintext = vec![0u8; ciphertext.len()];
    for (idx, chunk) in ciphertext.chunks(16).enumerate() {
        let ks = cipher.encrypt_block(&ccm_ctr_block(nonce, (idx + 1) as u32));
        for (j, &b) in chunk.iter().enumerate() {
            plaintext[idx * 16 + j] = b ^ ks[j];
        }
    }
    let raw_mac = ccm_cbc_mac(&cipher, nonce, &plaintext);
    let s0 = cipher.encrypt_block(&ccm_ctr_block(nonce, 0));
    let mut computed_tag = [0u8; 16];
    for i in 0..16 {
        computed_tag[i] = raw_mac[i] ^ s0[i];
    }
    if computed_tag.ct_eq(expected_tag).unwrap_u8() != 1 {
        return Err("BitLocker AES-CCM 密钥校验失败（恢复密钥或 FVEK 不匹配）".to_string());
    }
    Ok(plaintext)
}

// ============================================================================
// BitLocker Cipher Modes (XTS-AES-128/256, AES-CBC-128/256, Elephant Diffuser)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitLockerCipherMode {
    AesCbc128Diffuser = 0x8000,
    AesCbc256Diffuser = 0x8001,
    AesCbc128 = 0x8002,
    AesCbc256 = 0x8003,
    XtsAes128 = 0x8004,
    XtsAes256 = 0x8005,
}

impl BitLockerCipherMode {
    pub fn from_u32(val: u32) -> Option<Self> {
        // Windows 10/11 FVE metadata headers frequently pack two u16 cipher IDs into u32
        // (e.g. `0x80048004` for XTS-AES-128 or `0x80058005` for XTS-AES-256).
        match val & 0xFFFF {
            0x8000 => Some(Self::AesCbc128Diffuser),
            0x8001 => Some(Self::AesCbc256Diffuser),
            0x8002 => Some(Self::AesCbc128),
            0x8003 => Some(Self::AesCbc256),
            0x8004 => Some(Self::XtsAes128),
            0x8005 => Some(Self::XtsAes256),
            _ => None,
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "xts-aes-256" | "aes-xts-256" | "xts256" => Ok(Self::XtsAes256),
            "xts-aes-128" | "aes-xts-128" | "xts128" => Ok(Self::XtsAes128),
            "aes-cbc-256" | "cbc256" => Ok(Self::AesCbc256),
            "aes-cbc-128" | "cbc128" => Ok(Self::AesCbc128),
            "aes-cbc-256-diffuser" | "cbc256-diffuser" => Ok(Self::AesCbc256Diffuser),
            "aes-cbc-128-diffuser" | "cbc128-diffuser" => Ok(Self::AesCbc128Diffuser),
            other => Err(format!("不支持的 BitLocker 加密模式: '{other}'")),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AesCbc128Diffuser => "AES-CBC-128 + Elephant Diffuser",
            Self::AesCbc256Diffuser => "AES-CBC-256 + Elephant Diffuser",
            Self::AesCbc128 => "AES-CBC-128",
            Self::AesCbc256 => "AES-CBC-256",
            Self::XtsAes128 => "XTS-AES-128",
            Self::XtsAes256 => "XTS-AES-256",
        }
    }
}

#[inline]
fn xts_mul_alpha(t: &mut [u8; 16]) {
    let carry = (t[15] >> 7) & 1;
    for i in (1..16).rev() {
        t[i] = (t[i] << 1) | ((t[i - 1] >> 7) & 1);
    }
    t[0] = (t[0] << 1) ^ (carry * 0x87);
}

fn aes_cipher_from_slice(key: &[u8], bits: usize) -> Result<AesCipher, String> {
    match bits {
        128 if key.len() >= 16 => {
            let mut k = [0u8; 16];
            k.copy_from_slice(&key[..16]);
            Ok(AesCipher::new_128(&k))
        }
        256 if key.len() >= 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&key[..32]);
            Ok(AesCipher::new_256(&k))
        }
        _ => Err(format!(
            "BitLocker FVEK 密钥长度不足: 需要 {} 位密钥，实际收到 {} 字节",
            bits,
            key.len()
        )),
    }
}

fn split_xts_keys(fvek: &[u8], aes_bits: usize) -> Result<(AesCipher, AesCipher), String> {
    let key_bytes = aes_bits / 8;
    if fvek.len() < key_bytes * 2 {
        return Err(format!(
            "XTS-AES-{aes_bits} 需要 {} 字节密钥，实际收到 {} 字节",
            key_bytes * 2,
            fvek.len()
        ));
    }
    // Windows occasionally stores 64-byte padded FVEK buffers for XTS-128 with upper 16 bytes zeroed per half.
    let second_off = if aes_bits == 128 && fvek.len() >= 48 && fvek[16..32].iter().all(|&b| b == 0)
    {
        32
    } else {
        key_bytes
    };
    let enc = aes_cipher_from_slice(&fvek[..key_bytes], aes_bits)?;
    let twk = aes_cipher_from_slice(&fvek[second_off..second_off + key_bytes], aes_bits)?;
    Ok((enc, twk))
}

fn elephant_diffuser_b(w: &mut [u32], rc: [u32; 4]) {
    let n = w.len();
    for c in (0..5).rev() {
        let _ = c;
        for i in (0..n).rev() {
            let a = w[(i + n - 1) % n];
            let b = w[(i + n - 2) % n];
            let d = w[(i + n - 5) % n];
            w[i] = w[i].wrapping_sub(d ^ b.rotate_left(rc[i & 3]));
            let _ = a;
        }
    }
}

fn elephant_diffuser_a_inv(w: &mut [u32]) {
    let n = w.len();
    const RA: [u32; 4] = [9, 0, 13, 0];
    const RB: [u32; 4] = [0, 10, 0, 25];
    for _ in 0..3 {
        for i in (0..n).rev() {
            let x1 = w[(i + n - 2) % n];
            let x2 = w[(i + n - 5) % n];
            w[i] = w[i].wrapping_sub(x2 ^ x1.rotate_left(RA[i & 3]));
            let x1b = w[(i + n - 1) % n];
            let x2b = w[(i + n - 3) % n];
            w[i] = w[i].wrapping_sub(x2b ^ x1b.rotate_left(RB[i & 3]));
        }
    }
}

fn elephant_diffuser_b_inv(w: &mut [u32]) {
    let n = w.len();
    const RC: [u32; 4] = [10, 25, 9, 13];
    for _ in 0..5 {
        for i in (0..n).rev() {
            let x1 = w[(i + n - 2) % n];
            let x2 = w[(i + n - 5) % n];
            w[i] = w[i].wrapping_sub(x2 ^ x1.rotate_left(RC[i & 3]));
        }
    }
}

#[cfg(test)]
fn elephant_diffuser_fwd(sector: &mut [u8], key: &[u8]) {
    if sector.len() < 32 || sector.len() % 4 != 0 {
        return;
    }
    let n = sector.len() / 4;
    let mut w = Vec::with_capacity(n);
    for chunk in sector.chunks_exact(4) {
        w.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    const RA: [u32; 4] = [9, 0, 13, 0];
    const RB: [u32; 4] = [0, 10, 0, 25];
    const RC: [u32; 4] = [10, 25, 9, 13];
    // Apply A (3 cycles) then B (5 cycles) with key XOR
    for _ in 0..3 {
        for i in 0..n {
            let x1b = w[(i + n - 1) % n];
            let x2b = w[(i + n - 3) % n];
            w[i] = w[i].wrapping_add(x2b ^ x1b.rotate_left(RB[i & 3]));
            let x1 = w[(i + n - 2) % n];
            let x2 = w[(i + n - 5) % n];
            w[i] = w[i].wrapping_add(x2 ^ x1.rotate_left(RA[i & 3]));
        }
    }
    for _ in 0..5 {
        for i in 0..n {
            let x1 = w[(i + n - 2) % n];
            let x2 = w[(i + n - 5) % n];
            w[i] = w[i].wrapping_add(x2 ^ x1.rotate_left(RC[i & 3]));
        }
    }
    for (i, word) in w.iter().enumerate() {
        let bytes = word.to_le_bytes();
        let off = i * 4;
        for j in 0..4 {
            let kb = if key.is_empty() { 0 } else { key[(off + j) % key.len()] };
            sector[off + j] = bytes[j] ^ kb;
        }
    }
}

fn elephant_diffuser_decrypt(sector: &mut [u8], key: &[u8]) {
    if sector.len() < 32 || sector.len() % 4 != 0 {
        return;
    }
    if !key.is_empty() {
        for (i, b) in sector.iter_mut().enumerate() {
            *b ^= key[i % key.len()];
        }
    }
    let n = sector.len() / 4;
    let mut w = Vec::with_capacity(n);
    for chunk in sector.chunks_exact(4) {
        w.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    elephant_diffuser_b_inv(&mut w);
    elephant_diffuser_a_inv(&mut w);
    let _ = elephant_diffuser_b;
    for (i, word) in w.iter().enumerate() {
        sector[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

#[derive(Clone)]
pub(crate) struct BitLockerSectorKey {
    pub(crate) mode: BitLockerCipherMode,
    sector_size: u32,
    enc: AesCipher,
    twk: Option<AesCipher>,
    diffuser_key: Vec<u8>,
}

impl BitLockerSectorKey {
    #[cfg(test)]
    pub(crate) fn from_fvek(mode: BitLockerCipherMode, fvek: &[u8]) -> Result<Self, String> {
        Self::from_fvek_with_sector_size(mode, fvek, 512)
    }

    pub(crate) fn from_fvek_with_sector_size(
        mode: BitLockerCipherMode,
        fvek: &[u8],
        sector_size: u32,
    ) -> Result<Self, String> {
        let sector_size = sector_size.max(512);
        match mode {
            BitLockerCipherMode::XtsAes128 => {
                let (enc, twk) = split_xts_keys(fvek, 128)?;
                Ok(Self {
                    mode,
                    sector_size,
                    enc,
                    twk: Some(twk),
                    diffuser_key: Vec::new(),
                })
            }
            BitLockerCipherMode::XtsAes256 => {
                let (enc, twk) = split_xts_keys(fvek, 256)?;
                Ok(Self {
                    mode,
                    sector_size,
                    enc,
                    twk: Some(twk),
                    diffuser_key: Vec::new(),
                })
            }
            BitLockerCipherMode::AesCbc128 => Ok(Self {
                mode,
                sector_size,
                enc: aes_cipher_from_slice(fvek, 128)?,
                twk: None,
                diffuser_key: Vec::new(),
            }),
            BitLockerCipherMode::AesCbc256 => Ok(Self {
                mode,
                sector_size,
                enc: aes_cipher_from_slice(fvek, 256)?,
                twk: None,
                diffuser_key: Vec::new(),
            }),
            BitLockerCipherMode::AesCbc128Diffuser => {
                let enc = aes_cipher_from_slice(fvek, 128)?;
                let diffuser_key = if fvek.len() >= 48 {
                    fvek[16..].to_vec()
                } else {
                    Vec::new()
                };
                Ok(Self {
                    mode,
                    sector_size,
                    enc,
                    twk: None,
                    diffuser_key,
                })
            }
            BitLockerCipherMode::AesCbc256Diffuser => {
                let enc = aes_cipher_from_slice(fvek, 256)?;
                let diffuser_key = if fvek.len() >= 64 {
                    fvek[32..64].to_vec()
                } else {
                    Vec::new()
                };
                Ok(Self {
                    mode,
                    sector_size,
                    enc,
                    twk: None,
                    diffuser_key,
                })
            }
        }
    }

    pub(crate) fn decrypt_sector(&self, sector_byte_offset: u64, sector_buf: &mut [u8]) {
        if sector_buf.len() < 16 || sector_buf.len() % 16 != 0 {
            return;
        }
        let mut tweak_in = [0u8; 16];

        match self.mode {
            BitLockerCipherMode::XtsAes128 | BitLockerCipherMode::XtsAes256 => {
                let Some(twk) = self.twk.as_ref() else {
                    return;
                };
                // IEEE P1619 / Windows BitLocker XTS-AES tweaks by logical sector index (not byte offset).
                let sector_idx = sector_byte_offset / (self.sector_size.max(512) as u64);
                tweak_in[0..8].copy_from_slice(&sector_idx.to_le_bytes());
                let mut tweak = twk.encrypt_block(&tweak_in);
                for chunk in sector_buf.chunks_exact_mut(16) {
                    let mut blk = [0u8; 16];
                    for i in 0..16 {
                        blk[i] = chunk[i] ^ tweak[i];
                    }
                    let dec = self.enc.decrypt_block(&blk);
                    for i in 0..16 {
                        chunk[i] = dec[i] ^ tweak[i];
                    }
                    xts_mul_alpha(&mut tweak);
                }
            }
            BitLockerCipherMode::AesCbc128
            | BitLockerCipherMode::AesCbc256
            | BitLockerCipherMode::AesCbc128Diffuser
            | BitLockerCipherMode::AesCbc256Diffuser => {
                tweak_in[0..8].copy_from_slice(&sector_byte_offset.to_le_bytes());
                let mut prev = self.enc.encrypt_block(&tweak_in);
                for chunk in sector_buf.chunks_exact_mut(16) {
                    let mut ct = [0u8; 16];
                    ct.copy_from_slice(chunk);
                    let dec = self.enc.decrypt_block(&ct);
                    for i in 0..16 {
                        chunk[i] = dec[i] ^ prev[i];
                    }
                    prev = ct;
                }
                if matches!(
                    self.mode,
                    BitLockerCipherMode::AesCbc128Diffuser | BitLockerCipherMode::AesCbc256Diffuser
                ) {
                    elephant_diffuser_decrypt(sector_buf, &self.diffuser_key);
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn encrypt_sector(&self, sector_byte_offset: u64, sector_buf: &mut [u8]) {
        let mut tweak_in = [0u8; 16];
        match self.mode {
            BitLockerCipherMode::XtsAes128 | BitLockerCipherMode::XtsAes256 => {
                let twk = self.twk.as_ref().expect("XTS tweak key");
                let sector_idx = sector_byte_offset / (self.sector_size.max(512) as u64);
                tweak_in[0..8].copy_from_slice(&sector_idx.to_le_bytes());
                let mut tweak = twk.encrypt_block(&tweak_in);
                for chunk in sector_buf.chunks_exact_mut(16) {
                    let mut blk = [0u8; 16];
                    for i in 0..16 {
                        blk[i] = chunk[i] ^ tweak[i];
                    }
                    let enc = self.enc.encrypt_block(&blk);
                    for i in 0..16 {
                        chunk[i] = enc[i] ^ tweak[i];
                    }
                    xts_mul_alpha(&mut tweak);
                }
            }
            BitLockerCipherMode::AesCbc128
            | BitLockerCipherMode::AesCbc256
            | BitLockerCipherMode::AesCbc128Diffuser
            | BitLockerCipherMode::AesCbc256Diffuser => {
                tweak_in[0..8].copy_from_slice(&sector_byte_offset.to_le_bytes());
                if matches!(
                    self.mode,
                    BitLockerCipherMode::AesCbc128Diffuser | BitLockerCipherMode::AesCbc256Diffuser
                ) {
                    elephant_diffuser_fwd(sector_buf, &self.diffuser_key);
                }
                let mut prev = self.enc.encrypt_block(&tweak_in);
                for chunk in sector_buf.chunks_exact_mut(16) {
                    let mut blk = [0u8; 16];
                    for i in 0..16 {
                        blk[i] = chunk[i] ^ prev[i];
                    }
                    let enc = self.enc.encrypt_block(&blk);
                    chunk.copy_from_slice(&enc);
                    prev = enc;
                }
            }
        }
    }
}

// ============================================================================
// Recovery Password (48-digit) & FVEK Key Parsers + Stretch KDF
// ============================================================================

/// Validates a standard 48-digit BitLocker recovery password (`8` groups of `6` digits divisible by `11`)
/// and converts it to its 16-byte binary intermediate key.
pub fn parse_recovery_password(input: &str) -> Result<[u8; 16], String> {
    let digits: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .collect();
    if digits.len() != 48 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(
            "BitLocker 恢复密钥格式无效：必须为 48 位十进制数字（通常为 8 组 6 位数字）。".to_string(),
        );
    }
    let mut out = [0u8; 16];
    for i in 0..8 {
        let group = &digits[i * 6..(i + 1) * 6];
        let val: u32 = group
            .parse()
            .map_err(|_| format!("BitLocker 恢复密钥第 {} 组无法解析。", i + 1))?;
        if val % 11 != 0 {
            return Err(format!(
                "BitLocker 恢复密钥第 {} 组 ({group}) 校验和错误（必须能被 11 整除）。",
                i + 1
            ));
        }
        let word = val / 11;
        if word > 0xFFFF {
            return Err(format!(
                "BitLocker 恢复密钥第 {} 组 ({group}) 超出有效 16 位范围。",
                i + 1
            ));
        }
        out[i * 2..i * 2 + 2].copy_from_slice(&(word as u16).to_le_bytes());
    }
    Ok(out)
}

/// Executes BitLocker's 1,048,576-round SHA-256 key-stretching KDF over `(raw_16, salt_16)`.
pub fn derive_recovery_stretch_key(raw_16: &[u8; 16], salt: &[u8; 16]) -> [u8; 32] {
    let initial: [u8; 32] = Sha256::digest(raw_16).into();
    let mut updated = [0u8; 32];
    for iter in 0..RECOVERY_STRETCH_ROUNDS {
        let mut h = Sha256::new();
        h.update(updated);
        h.update(initial);
        h.update(salt);
        h.update((iter as u64).to_le_bytes());
        updated = h.finalize().into();
    }
    updated
}

/// Parses a hex FVEK key (32 or 64 bytes) ignoring spaces, hyphens, and colons.
pub fn parse_fvek_hex(hex_str: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = hex_str
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != ':')
        .collect();
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("BitLocker FVEK 十六进制格式无效。".to_string());
    }
    let bytes = hex::decode(&cleaned).map_err(|e| format!("解析 BitLocker FVEK 失败: {e}"))?;
    if !matches!(bytes.len(), 16 | 32 | 48 | 64) {
        return Err(format!(
            "BitLocker FVEK 字节长度无效 ({} B)：通常应为 32 B (64 hex) 或 64 B (128 hex)。",
            bytes.len()
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
pub(crate) fn encode_recovery_password_from_bytes(raw_16: &[u8; 16]) -> String {
    (0..8)
        .map(|i| {
            let w = u16::from_le_bytes([raw_16[i * 2], raw_16[i * 2 + 1]]) as u32;
            format!("{:06}", w * 11)
        })
        .collect::<Vec<_>>()
        .join("-")
}

// ============================================================================
// FVE Volume Header & Metadata Block Parser
// ============================================================================

#[derive(Debug, Clone)]
pub struct BitLockerHeaderInfo {
    pub sector_size: u32,
    pub total_bytes: u64,
    pub volume_guid: String,
    pub metadata_offsets: [u64; 3],
}

#[derive(Debug, Clone)]
struct RecoveryVmkProtector {
    salt: [u8; 16],
    nonce: [u8; 12],
    mac: [u8; 16],
    ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
struct ParsedFveMetadata {
    encryption_method: u32,
    volume_guid: String,
    volume_header_offset: u64,
    volume_header_sectors: u32,
    recovery_vmks: Vec<RecoveryVmkProtector>,
    fvek_nonce: [u8; 12],
    fvek_mac: [u8; 16],
    fvek_ciphertext: Vec<u8>,
    has_fvek: bool,
}

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn format_guid_le(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32_le(&b[0..4]),
        u16_le(&b[4..6]),
        u16_le(&b[6..8]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Probes whether `dev` at `part_start_byte` begins with a BitLocker `-FVE-FS-` volume header.
pub fn probe_bitlocker_header(
    dev: &dyn VirtualBlockDevice,
    part_start_byte: u64,
) -> Option<BitLockerHeaderInfo> {
    let mut sec0 = [0u8; 512];
    if dev.read_at(part_start_byte, &mut sec0).ok()? < 512 {
        return None;
    }
    if &sec0[3..11] != FVE_SIGNATURE {
        return None;
    }
    let bps = u16_le(&sec0[11..13]) as u32;
    let sector_size = if bps.is_power_of_two() && (512..=4096).contains(&bps) {
        bps
    } else {
        512
    };
    let sectors_32 = u32_le(&sec0[0x20..0x24]) as u64;
    let sectors_64 = u64_le(&sec0[0x28..0x30]);
    let sectors = if sectors_64 > 0 { sectors_64 } else { sectors_32 };
    let avail = dev.logical_size().saturating_sub(part_start_byte);
    let total_bytes = if sectors > 0 {
        sectors.saturating_mul(sector_size as u64).min(avail)
    } else {
        avail
    };
    let metadata_offsets = [
        u64_le(&sec0[0xB0..0xB8]),
        u64_le(&sec0[0xB8..0xC0]),
        u64_le(&sec0[0xC0..0xC8]),
    ];
    let volume_guid = format_guid_le(&sec0[0xA0..0xB0]);
    Some(BitLockerHeaderInfo {
        sector_size,
        total_bytes,
        volume_guid,
        metadata_offsets,
    })
}

fn parse_aes_ccm_datum(payload: &[u8]) -> Option<([u8; 12], [u8; 16], Vec<u8>)> {
    if payload.len() <= 28 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&payload[0..12]);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&payload[12..28]);
    Some((nonce, mac, payload[28..].to_vec()))
}

fn parse_stretch_and_ccm_from_vmk(vmk_payload: &[u8]) -> Option<RecoveryVmkProtector> {
    if vmk_payload.len() < 28 {
        return None;
    }
    // Offset 26..28: protection_type (0x0800 = Recovery Password)
    let prot_type = u16_le(&vmk_payload[26..28]);
    if prot_type != 0x0800 {
        return None;
    }
    let mut salt: Option<[u8; 16]> = None;
    let mut ccm: Option<([u8; 12], [u8; 16], Vec<u8>)> = None;

    fn walk_subdatums(
        buf: &[u8],
        salt: &mut Option<[u8; 16]>,
        ccm: &mut Option<([u8; 12], [u8; 16], Vec<u8>)>,
    ) {
        let mut pos = 0usize;
        while pos + 8 <= buf.len() {
            let sz = u16_le(&buf[pos..pos + 2]) as usize;
            let _entry_type = u16_le(&buf[pos + 2..pos + 4]);
            let val_type = u16_le(&buf[pos + 4..pos + 6]);
            if sz < 8 || pos + sz > buf.len() {
                break;
            }
            let body = &buf[pos + 8..pos + sz];
            match val_type {
                0x0003 if body.len() >= 20 => {
                    let mut s = [0u8; 16];
                    s.copy_from_slice(&body[4..20]);
                    *salt = Some(s);
                    if body.len() > 20 {
                        walk_subdatums(&body[20..], salt, ccm);
                    }
                }
                0x0005 => {
                    if let Some(parsed) = parse_aes_ccm_datum(body) {
                        *ccm = Some(parsed);
                    }
                }
                _ => {}
            }
            pos += sz;
        }
    }

    walk_subdatums(&vmk_payload[28..], &mut salt, &mut ccm);
    match (salt, ccm) {
        (Some(s), Some((nonce, mac, ciphertext))) => Some(RecoveryVmkProtector {
            salt: s,
            nonce,
            mac,
            ciphertext,
        }),
        _ => None,
    }
}

fn parse_fve_metadata_at(
    dev: &dyn VirtualBlockDevice,
    part_start_byte: u64,
    rel_offset: u64,
) -> Result<ParsedFveMetadata, String> {
    if rel_offset == 0 {
        return Err("FVE 元数据偏移为 0".to_string());
    }
    let abs_off = part_start_byte.saturating_add(rel_offset);
    let mut head = [0u8; 0x70];
    if dev.read_at(abs_off, &mut head)? < 0x70 {
        return Err("读取 FVE 元数据块头部不足".to_string());
    }
    if &head[0..8] != FVE_SIGNATURE {
        return Err("未命中 FVE 元数据块 -FVE-FS- 签名".to_string());
    }
    let block_ver = u16_le(&head[0x0A..0x0C]);
    let header_sectors = u32_le(&head[0x1C..0x20]).max(1).min(128);
    let volume_header_offset = u64_le(&head[0x38..0x40]);

    let meta_hdr = &head[0x40..0x70];
    let dataset_size = u32_le(&meta_hdr[0..4]) as usize;
    let hdr_size = u32_le(&meta_hdr[8..12]).max(48) as usize;
    let volume_guid = format_guid_le(&meta_hdr[16..32]);
    let encryption_method = u32_le(&meta_hdr[36..40]);

    let _ = block_ver;
    if dataset_size <= hdr_size || dataset_size > 1_048_576 {
        return Err(format!("FVE 元数据大小异常: {dataset_size}"));
    }

    let mut block = vec![0u8; 0x40 + dataset_size];
    let n = dev.read_at(abs_off, &mut block)?;
    if n < block.len() {
        return Err("读取完整 FVE 元数据块失败".to_string());
    }

    let mut recovery_vmks = Vec::new();
    let mut fvek_nonce = [0u8; 12];
    let mut fvek_mac = [0u8; 16];
    let mut fvek_ciphertext = Vec::new();
    let mut has_fvek = false;
    let mut override_hdr_offset = volume_header_offset;
    let mut override_hdr_sectors = header_sectors;

    let mut pos = 0x40 + hdr_size;
    let end = 0x40 + dataset_size;
    while pos + 8 <= end {
        let entry_size = u16_le(&block[pos..pos + 2]) as usize;
        let entry_type = u16_le(&block[pos + 2..pos + 4]);
        let value_type = u16_le(&block[pos + 4..pos + 6]);
        if entry_size < 8 || pos + entry_size > end {
            break;
        }
        let payload = &block[pos + 8..pos + entry_size];
        match (entry_type, value_type) {
            (0x0002, _) => {
                if let Some(vmk) = parse_stretch_and_ccm_from_vmk(payload) {
                    recovery_vmks.push(vmk);
                }
            }
            (0x0003, 0x0005) => {
                if let Some((nonce, mac, ct)) = parse_aes_ccm_datum(payload) {
                    fvek_nonce = nonce;
                    fvek_mac = mac;
                    fvek_ciphertext = ct;
                    has_fvek = true;
                }
            }
            (0x0007, 0x000F) | (0x000F, 0x000F) if payload.len() >= 16 => {
                // Note: `(0x0007, 0x0002)` is the UTF-16LE volume description string; only `0x000F`
                // (OffsetAndSize) carries the backed-up encrypted volume header offset & size.
                let off = u64_le(&payload[0..8]);
                let raw_sz = u64_le(&payload[8..16]);
                let secs = if raw_sz >= 512 && raw_sz % 512 == 0 {
                    (raw_sz / 512).clamp(1, 128) as u32
                } else {
                    raw_sz.clamp(1, 128) as u32
                };
                if off > 0 {
                    override_hdr_offset = off;
                    override_hdr_sectors = secs;
                }
            }
            _ => {}
        }
        pos += entry_size;
    }

    Ok(ParsedFveMetadata {
        encryption_method,
        volume_guid,
        volume_header_offset: override_hdr_offset,
        volume_header_sectors: override_hdr_sectors,
        recovery_vmks,
        fvek_nonce,
        fvek_mac,
        fvek_ciphertext,
        has_fvek,
    })
}

fn unwrap_key_datum(plaintext: &[u8]) -> Result<(Option<u32>, Vec<u8>), String> {
    if plaintext.len() >= 12 {
        let sz = u16_le(&plaintext[0..2]) as usize;
        let val_type = u16_le(&plaintext[4..6]);
        let method = u32_le(&plaintext[8..12]);
        if sz >= 12 && sz <= plaintext.len() && val_type == 0x0001 {
            return Ok((Some(method), plaintext[12..sz].to_vec()));
        }
    }
    if matches!(plaintext.len(), 16 | 32 | 48 | 64) {
        return Ok((None, plaintext.to_vec()));
    }
    Err(format!(
        "解密后的 FVE 密钥结构无法识别 (len={})",
        plaintext.len()
    ))
}

fn parse_first_valid_metadata(
    dev: &dyn VirtualBlockDevice,
    part_start_byte: u64,
    hdr: &BitLockerHeaderInfo,
) -> Result<ParsedFveMetadata, String> {
    let mut last_err = "未找到有效 BitLocker FVE 元数据副本".to_string();
    for off in hdr.metadata_offsets {
        if off == 0 {
            continue;
        }
        match parse_fve_metadata_at(dev, part_start_byte, off) {
            Ok(meta) => return Ok(meta),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

// ============================================================================
// BitLockerBlockDevice (VirtualBlockDevice implementation)
// ============================================================================

/// Read-only decrypting `VirtualBlockDevice` exposing plaintext sectors of a BitLocker partition.
pub struct BitLockerBlockDevice {
    inner: Arc<dyn VirtualBlockDevice>,
    part_start_byte: u64,
    logical_size: u64,
    sector_size: u32,
    sector_key: BitLockerSectorKey,
    volume_header_override: Vec<u8>,
    cache: Mutex<LruMap<u64, Arc<[u8]>>>,
    info: ContainerInfo,
    pub unlock_spec: BitLockerUnlockSpec,
}

impl BitLockerBlockDevice {
    /// Opens and unlocks a BitLocker partition starting at `part_start_byte` in `inner`.
    pub fn open(
        inner: Arc<dyn VirtualBlockDevice>,
        part_start_byte: u64,
        partition_size_bytes: u64,
        partition_index: Option<usize>,
        cred: &BitLockerCredential,
    ) -> Result<Self, String> {
        let hdr = probe_bitlocker_header(inner.as_ref(), part_start_byte)
            .ok_or_else(|| "指定分区未检测到 BitLocker (-FVE-FS-) 卷头。".to_string())?;
        let meta = parse_first_valid_metadata(inner.as_ref(), part_start_byte, &hdr)?;

        let (cipher_mode, fvek_bytes, unlock_mode) = if let Some(ref fvek_hex) = cred.fvek_hex {
            let raw = parse_fvek_hex(fvek_hex)?;
            let mode = if let Some(ref over) = cred.cipher_override {
                BitLockerCipherMode::parse_str(over)?
            } else {
                BitLockerCipherMode::from_u32(meta.encryption_method).unwrap_or(if raw.len() >= 64 {
                    BitLockerCipherMode::XtsAes256
                } else {
                    BitLockerCipherMode::XtsAes128
                })
            };
            (mode, raw, "fvek".to_string())
        } else if let Some(ref rec_pw) = cred.recovery_password {
            if !meta.has_fvek {
                return Err("FVE 元数据缺少加密后的 FVEK 条目。".to_string());
            }
            if meta.recovery_vmks.is_empty() {
                return Err("FVE 元数据中未找到 48 位恢复密钥保护程序 (VMK 0x0800)。".to_string());
            }
            let intermediate = parse_recovery_password(rec_pw)?;
            let mut vmk_key_opt: Option<[u8; 32]> = None;
            let mut last_err = "恢复密钥未能解密任何 VMK".to_string();
            for vmk in &meta.recovery_vmks {
                let stretch = derive_recovery_stretch_key(&intermediate, &vmk.salt);
                match aes256_ccm_decrypt(&stretch, &vmk.nonce, &vmk.mac, &vmk.ciphertext) {
                    Ok(pt) => {
                        let (_m, key_bytes) = unwrap_key_datum(&pt)?;
                        if key_bytes.len() >= 32 {
                            let mut k = [0u8; 32];
                            k.copy_from_slice(&key_bytes[..32]);
                            vmk_key_opt = Some(k);
                            break;
                        }
                    }
                    Err(e) => last_err = e,
                }
            }
            let vmk_key = vmk_key_opt.ok_or(last_err)?;
            let fvek_pt = aes256_ccm_decrypt(
                &vmk_key,
                &meta.fvek_nonce,
                &meta.fvek_mac,
                &meta.fvek_ciphertext,
            )?;
            let (fvek_method_opt, raw_fvek) = unwrap_key_datum(&fvek_pt)?;
            let mode = if let Some(ref over) = cred.cipher_override {
                BitLockerCipherMode::parse_str(over)?
            } else {
                fvek_method_opt
                    .and_then(BitLockerCipherMode::from_u32)
                    .or_else(|| BitLockerCipherMode::from_u32(meta.encryption_method))
                    .ok_or_else(|| {
                        format!(
                            "未知的 BitLocker 加密算法标识: 0x{:08X}",
                            meta.encryption_method
                        )
                    })?
            };
            (mode, raw_fvek, "recovery_password".to_string())
        } else {
            return Err("解锁 BitLocker 卷需要提供 48 位恢复密钥或 FVEK。".to_string());
        };

        let sector_size = hdr.sector_size.max(512);
        let sector_key =
            BitLockerSectorKey::from_fvek_with_sector_size(cipher_mode, &fvek_bytes, sector_size)?;
        let volume_size = if partition_size_bytes > 0 {
            hdr.total_bytes.min(partition_size_bytes)
        } else {
            hdr.total_bytes
        };

        // Decrypt the backed-up original boot sector(s) stored at meta.volume_header_offset
        let mut volume_header_override = Vec::new();
        if meta.volume_header_offset > 0 && meta.volume_header_sectors > 0 {
            let hdr_bytes_len =
                (meta.volume_header_sectors as usize).saturating_mul(sector_size as usize);
            let mut backup = vec![0u8; hdr_bytes_len];
            let read_n = inner
                .read_at(part_start_byte.saturating_add(meta.volume_header_offset), &mut backup)
                .unwrap_or(0);
            if read_n >= sector_size as usize {
                backup.truncate((read_n / sector_size as usize) * sector_size as usize);
                for (sec_idx, chunk) in backup.chunks_exact_mut(sector_size as usize).enumerate() {
                    let tweak_off = meta
                        .volume_header_offset
                        .saturating_add((sec_idx as u64) * (sector_size as u64));
                    sector_key.decrypt_sector(tweak_off, chunk);
                }
                volume_header_override = backup;
            }
        }

        let guid = if !meta.volume_guid.is_empty() {
            meta.volume_guid
        } else {
            hdr.volume_guid
        };
        let info = ContainerInfo {
            format_name: format!("BitLocker ({})", cipher_mode.label()),
            logical_size: volume_size,
            e01_evf_signature: inner.container_info().e01_evf_signature.clone(),
            logical_sector_size: sector_size,
            ..Default::default()
        };
        let unlock_spec = BitLockerUnlockSpec {
            partition_index,
            partition_start_sector: Some(part_start_byte / sector_size as u64),
            encryption_method: Some(cipher_mode.label().to_string()),
            volume_guid: if guid.is_empty() { None } else { Some(guid) },
            unlock_mode: Some(unlock_mode),
        };

        Ok(Self {
            inner,
            part_start_byte,
            logical_size: volume_size,
            sector_size,
            sector_key,
            volume_header_override,
            cache: Mutex::new(LruMap::new(BITLOCKER_SECTOR_CACHE_CAP)),
            info,
            unlock_spec,
        })
    }

    fn read_decrypted_sector(&self, sector_idx: u64) -> Result<Arc<[u8]>, String> {
        if let Ok(mut g) = self.cache.lock() {
            if let Some(hit) = g.get(&sector_idx) {
                return Ok(Arc::clone(hit));
            }
        }

        let ss = self.sector_size as u64;
        let rel_byte = sector_idx.saturating_mul(ss);
        let mut buf = vec![0u8; self.sector_size as usize];
        if (rel_byte as usize) < self.volume_header_override.len() {
            let start = rel_byte as usize;
            let end = (start + self.sector_size as usize).min(self.volume_header_override.len());
            buf[..end - start].copy_from_slice(&self.volume_header_override[start..end]);
        } else {
            let abs_off = self.part_start_byte.saturating_add(rel_byte);
            let n = self.inner.read_at(abs_off, &mut buf)?;
            if n == self.sector_size as usize {
                self.sector_key.decrypt_sector(rel_byte, &mut buf);
            }
        }

        let arc: Arc<[u8]> = Arc::from(buf);
        if let Ok(mut g) = self.cache.lock() {
            g.put(sector_idx, Arc::clone(&arc));
        }
        Ok(arc)
    }
}

impl VirtualBlockDevice for BitLockerBlockDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if buf.is_empty() || offset >= self.logical_size {
            return Ok(0);
        }
        let target_len = ((self.logical_size - offset).min(buf.len() as u64)) as usize;
        let ss = self.sector_size as u64;
        let mut copied = 0usize;
        while copied < target_len {
            let cur = offset + copied as u64;
            let sec_idx = cur / ss;
            let in_sec = (cur % ss) as usize;
            let take = (target_len - copied).min(self.sector_size as usize - in_sec);
            let sec = self.read_decrypted_sector(sec_idx)?;
            buf[copied..copied + take].copy_from_slice(&sec[in_sec..in_sec + take]);
            copied += take;
        }
        Ok(copied)
    }
}

// ============================================================================
// BLKR Extent Wrapper Codec + Process-Local In-Memory Key Ring
// ============================================================================

/// Encodes `(part_start_byte, inner_extent_blob)` into a compact `BLKR` extent blob.
/// Layout: `b"BLKR"` (4B) | `part_start_byte` (`u64 LE`) | `inner_extent_blob`.
pub fn encode_bitlocker_extent(part_start_byte: u64, inner_extent_blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + inner_extent_blob.len());
    out.extend_from_slice(BLKR_EXTENT_MAGIC);
    out.extend_from_slice(&part_start_byte.to_le_bytes());
    out.extend_from_slice(inner_extent_blob);
    out
}

/// Decodes a `BLKR` extent blob into `(part_start_byte, inner_extent_blob)`.
pub fn decode_bitlocker_extent(blob: &[u8]) -> Option<(u64, &[u8])> {
    if blob.len() < 12 || &blob[..4] != BLKR_EXTENT_MAGIC {
        return None;
    }
    let part_start_byte = u64_le(&blob[4..12]);
    Some((part_start_byte, &blob[12..]))
}

static BITLOCKER_KEY_RING: OnceLock<Mutex<HashMap<(String, String), Vec<BitLockerCredential>>>> =
    OnceLock::new();

fn normalize_case_key(case_dir: &std::path::Path) -> String {
    let canon = std::fs::canonicalize(case_dir).unwrap_or_else(|_| case_dir.to_path_buf());
    let s = canon.to_string_lossy().replace('\\', "/");
    let trimmed = s.strip_prefix("//?/").unwrap_or(&s);
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Stores a runtime-only `BitLockerCredential` in memory for `(case_dir, source_id)`.
pub fn register_bitlocker_credential(
    case_dir: &std::path::Path,
    source_id: &str,
    cred: BitLockerCredential,
) {
    let ring = BITLOCKER_KEY_RING.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut map) = ring.lock() {
        let key = (normalize_case_key(case_dir), source_id.trim().to_string());
        let list = map.entry(key).or_default();
        list.retain(|c| {
            let exact_same = c.partition_index == cred.partition_index
                && c.partition_start_sector == cred.partition_start_sector;
            let upgrading_idx_only = cred.partition_index.is_some()
                && cred.partition_start_sector.is_some()
                && c.partition_index == cred.partition_index
                && c.partition_start_sector.is_none();
            !exact_same && !upgrading_idx_only
        });
        list.push(cred);
    }
}

/// Returns a copy of in-memory `BitLockerCredential`s registered for `(case_dir, source_id)`.
pub fn get_bitlocker_credentials(
    case_dir: &std::path::Path,
    source_id: &str,
) -> Vec<BitLockerCredential> {
    let ring = BITLOCKER_KEY_RING.get_or_init(|| Mutex::new(HashMap::new()));
    ring.lock()
        .ok()
        .and_then(|map| {
            map.get(&(normalize_case_key(case_dir), source_id.trim().to_string()))
                .cloned()
        })
        .unwrap_or_default()
}

/// Removes all cached in-memory credentials for `(case_dir, source_id)`.
pub fn clear_bitlocker_credentials(case_dir: &std::path::Path, source_id: &str) {
    if let Some(ring) = BITLOCKER_KEY_RING.get() {
        if let Ok(mut map) = ring.lock() {
            map.remove(&(normalize_case_key(case_dir), source_id.trim().to_string()));
        }
    }
}

/// Synthesizes a valid BitLocker v2 partition image wrapping `plaintext_volume` with deterministic
/// FVE metadata (Recovery Password VMK + AES-256-CCM + backed-up encrypted boot sectors).
#[cfg(test)]
pub(crate) fn build_synthetic_bitlocker_volume(
    plaintext_volume: &[u8],
    mode: BitLockerCipherMode,
    recovery_pw_raw: &[u8; 16],
    fvek: &[u8],
) -> Vec<u8> {
    let sector_size = 512usize;
    let vol_sectors = plaintext_volume.len().div_ceil(sector_size).max(32);
    let plain_len = vol_sectors * sector_size;
    let backup_offset: u64 = 0x10_0000; // 1 MiB inside partition
    let backup_sectors: usize = 16; // 8 KiB
    let meta_offset: u64 = 0x20_0000; // 2 MiB inside partition

    // Reserve enough trailing room for backup header & metadata block AFTER plaintext volume sectors
    let total_size = ((plain_len as u64).max(meta_offset + 65_536) as usize).max(0x21_0000);
    let mut disk = vec![0u8; total_size];

    let sector_key = BitLockerSectorKey::from_fvek(mode, fvek).expect("valid FVEK");
    // 1. Encrypt original sectors 16..vol_sectors in place; sectors 0..16 move to backup_offset
    for sec_idx in 0..vol_sectors {
        let src_start = sec_idx * sector_size;
        let src_end = (src_start + sector_size).min(plaintext_volume.len());
        let mut sec_buf = vec![0u8; sector_size];
        if src_start < plaintext_volume.len() {
            sec_buf[..src_end - src_start].copy_from_slice(&plaintext_volume[src_start..src_end]);
        }
        if sec_idx < backup_sectors {
            let dest_off = (backup_offset as usize) + sec_idx * sector_size;
            let tweak = backup_offset + (sec_idx * sector_size) as u64;
            sector_key.encrypt_sector(tweak, &mut sec_buf);
            disk[dest_off..dest_off + sector_size].copy_from_slice(&sec_buf);
        } else {
            let tweak = (sec_idx * sector_size) as u64;
            sector_key.encrypt_sector(tweak, &mut sec_buf);
            disk[src_start..src_start + sector_size].copy_from_slice(&sec_buf);
        }
    }

    // 2. Write -FVE-FS- volume boot sector at sector 0
    let mut hdr0 = [0u8; 512];
    hdr0[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    hdr0[3..11].copy_from_slice(FVE_SIGNATURE);
    hdr0[11..13].copy_from_slice(&(sector_size as u16).to_le_bytes());
    hdr0[13] = 1;
    hdr0[0x28..0x30].copy_from_slice(&(vol_sectors as u64).to_le_bytes());
    let guid: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    hdr0[0xA0..0xB0].copy_from_slice(&guid);
    hdr0[0xB0..0xB8].copy_from_slice(&meta_offset.to_le_bytes());
    hdr0[510] = 0x55;
    hdr0[511] = 0xAA;
    disk[0..512].copy_from_slice(&hdr0);

    // 3. Build FVE Metadata Entries
    let salt: [u8; 16] = [0x42; 16];
    let vmk_key: [u8; 32] = [0x7A; 32];
    let stretch_key = derive_recovery_stretch_key(recovery_pw_raw, &salt);

    let make_key_datum = |method: u32, raw_key: &[u8]| -> Vec<u8> {
        let sz = (12 + raw_key.len()) as u16;
        let mut d = Vec::with_capacity(sz as usize);
        d.extend_from_slice(&sz.to_le_bytes());
        d.extend_from_slice(&0x0000u16.to_le_bytes());
        d.extend_from_slice(&0x0001u16.to_le_bytes()); // ValueType: Key
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&method.to_le_bytes());
        d.extend_from_slice(raw_key);
        d
    };
    let wrap_ccm_datum = |entry_type: u16, wrap_key: &[u8; 32], nonce: &[u8; 12], pt: &[u8]| -> Vec<u8> {
        let (ct, tag) = aes256_ccm_encrypt(wrap_key, nonce, pt);
        let sz = (8 + 12 + 16 + ct.len()) as u16;
        let mut d = Vec::with_capacity(sz as usize);
        d.extend_from_slice(&sz.to_le_bytes());
        d.extend_from_slice(&entry_type.to_le_bytes());
        d.extend_from_slice(&0x0005u16.to_le_bytes()); // ValueType: AesCcmEncryptedKey
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(nonce);
        d.extend_from_slice(&tag);
        d.extend_from_slice(&ct);
        d
    };

    // VMK Entry (0x0002, ValueType 0x0008): 28B header + StretchKey(0x0003) + AesCcm(VMK)
    let vmk_plain_datum = make_key_datum(0x2000, &vmk_key);
    let vmk_ccm_sub = wrap_ccm_datum(0x0000, &stretch_key, &[0x11; 12], &vmk_plain_datum);
    let stretch_sub_sz = (8 + 4 + 16 + vmk_ccm_sub.len()) as u16;
    let mut stretch_sub = Vec::with_capacity(stretch_sub_sz as usize);
    stretch_sub.extend_from_slice(&stretch_sub_sz.to_le_bytes());
    stretch_sub.extend_from_slice(&0x0000u16.to_le_bytes());
    stretch_sub.extend_from_slice(&0x0003u16.to_le_bytes()); // StretchKey
    stretch_sub.extend_from_slice(&0u16.to_le_bytes());
    stretch_sub.extend_from_slice(&0x2000u32.to_le_bytes());
    stretch_sub.extend_from_slice(&salt);
    stretch_sub.extend_from_slice(&vmk_ccm_sub);

    let vmk_entry_sz = (8 + 28 + stretch_sub.len()) as u16;
    let mut entries = Vec::new();
    entries.extend_from_slice(&vmk_entry_sz.to_le_bytes());
    entries.extend_from_slice(&0x0002u16.to_le_bytes()); // EntryType: VMK
    entries.extend_from_slice(&0x0008u16.to_le_bytes());
    entries.extend_from_slice(&0u16.to_le_bytes());
    entries.extend_from_slice(&guid); // key GUID (16B)
    entries.extend_from_slice(&0u64.to_le_bytes()); // FILETIME (8B)
    entries.extend_from_slice(&0u16.to_le_bytes()); // reserved (2B)
    entries.extend_from_slice(&0x0800u16.to_le_bytes()); // Recovery password protection (2B)
    entries.extend_from_slice(&stretch_sub);

    // FVEK Entry (0x0003, ValueType 0x0005)
    let fvek_plain_datum = make_key_datum(mode as u32, fvek);
    let fvek_entry = wrap_ccm_datum(0x0003, &vmk_key, &[0x22; 12], &fvek_plain_datum);
    entries.extend_from_slice(&fvek_entry);

    // Description Entry (0x0007, ValueType 0x0002): UTF-16LE volume label (must NOT override backup header)
    let desc_utf16: Vec<u8> = "TEST_VOL_LABEL"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let desc_sz = (8 + desc_utf16.len()) as u16;
    let mut desc_entry = Vec::with_capacity(desc_sz as usize);
    desc_entry.extend_from_slice(&desc_sz.to_le_bytes());
    desc_entry.extend_from_slice(&0x0007u16.to_le_bytes());
    desc_entry.extend_from_slice(&0x0002u16.to_le_bytes());
    desc_entry.extend_from_slice(&0u16.to_le_bytes());
    desc_entry.extend_from_slice(&desc_utf16);
    entries.extend_from_slice(&desc_entry);

    // Header Block Entry (0x0007, ValueType 0x000F) with byte size (backup_sectors * 512)
    let mut hdr_entry = Vec::with_capacity(24);
    hdr_entry.extend_from_slice(&24u16.to_le_bytes());
    hdr_entry.extend_from_slice(&0x0007u16.to_le_bytes());
    hdr_entry.extend_from_slice(&0x000Fu16.to_le_bytes());
    hdr_entry.extend_from_slice(&0u16.to_le_bytes());
    hdr_entry.extend_from_slice(&backup_offset.to_le_bytes());
    hdr_entry.extend_from_slice(&((backup_sectors * sector_size) as u64).to_le_bytes());
    entries.extend_from_slice(&hdr_entry);

    let dataset_size = (48 + entries.len()) as u32;
    let moff = meta_offset as usize;
    disk[moff..moff + 8].copy_from_slice(FVE_SIGNATURE);
    disk[moff + 0x0A..moff + 0x0C].copy_from_slice(&2u16.to_le_bytes()); // v2
    disk[moff + 0x10..moff + 0x18].copy_from_slice(&(plain_len as u64).to_le_bytes());
    disk[moff + 0x1C..moff + 0x20].copy_from_slice(&(backup_sectors as u32).to_le_bytes());
    disk[moff + 0x20..moff + 0x28].copy_from_slice(&meta_offset.to_le_bytes());
    disk[moff + 0x38..moff + 0x40].copy_from_slice(&backup_offset.to_le_bytes());

    // 48-byte Metadata Header at +0x40 (pack Windows 10/11 style `(mode << 16) | mode`)
    let packed_mode = ((mode as u32) << 16) | (mode as u32);
    let mh = moff + 0x40;
    disk[mh..mh + 4].copy_from_slice(&dataset_size.to_le_bytes());
    disk[mh + 4..mh + 8].copy_from_slice(&1u32.to_le_bytes());
    disk[mh + 8..mh + 12].copy_from_slice(&48u32.to_le_bytes());
    disk[mh + 12..mh + 16].copy_from_slice(&dataset_size.to_le_bytes());
    disk[mh + 16..mh + 32].copy_from_slice(&guid);
    disk[mh + 36..mh + 40].copy_from_slice(&packed_mode.to_le_bytes());
    disk[mh + 48..mh + 48 + entries.len()].copy_from_slice(&entries);

    disk
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemTestDev {
        data: Vec<u8>,
        info: ContainerInfo,
    }

    impl MemTestDev {
        fn new(data: Vec<u8>) -> Self {
            let info = ContainerInfo {
                format_name: "MemTest".to_string(),
                logical_size: data.len() as u64,
                logical_sector_size: 512,
                ..Default::default()
            };
            Self { data, info }
        }
    }

    impl VirtualBlockDevice for MemTestDev {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            let off = offset as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }
    }

    #[test]
    fn aes_fips197_vectors_and_ccm_roundtrip() {
        // FIPS 197 Appendix C.1 (AES-128)
        let k128 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let c128 = AesCipher::new_128(&k128);
        let ct128 = c128.encrypt_block(&pt);
        assert_eq!(
            ct128,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
        assert_eq!(c128.decrypt_block(&ct128), pt);

        // FIPS 197 Appendix C.3 (AES-256)
        let k256: [u8; 32] = core::array::from_fn(|i| i as u8);
        let c256 = AesCipher::new_256(&k256);
        let ct256 = c256.encrypt_block(&pt);
        assert_eq!(
            ct256,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
        assert_eq!(c256.decrypt_block(&ct256), pt);

        // AES-256-CCM roundtrip + tamper rejection
        let nonce = [0xA5; 12];
        let payload = b"BitLocker FVEK key wrapping test";
        let (ct, tag) = aes256_ccm_encrypt(&k256, &nonce, payload);
        let dec = aes256_ccm_decrypt(&k256, &nonce, &tag, &ct).unwrap();
        assert_eq!(dec, payload);
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        assert!(aes256_ccm_decrypt(&k256, &nonce, &bad_tag, &ct).is_err());
    }

    #[test]
    fn xts_cbc_elephant_and_recovery_password_validation() {
        let fvek64: Vec<u8> = (0..64u8).collect();
        for mode in [
            BitLockerCipherMode::XtsAes256,
            BitLockerCipherMode::XtsAes128,
            BitLockerCipherMode::AesCbc256,
            BitLockerCipherMode::AesCbc128,
            BitLockerCipherMode::AesCbc256Diffuser,
            BitLockerCipherMode::AesCbc128Diffuser,
        ] {
            let sk = BitLockerSectorKey::from_fvek(mode, &fvek64).unwrap();
            let orig: Vec<u8> = (0..512).map(|i| ((i * 7 + 13) & 0xFF) as u8).collect();
            let mut work = orig.clone();
            sk.encrypt_sector(0x4000, &mut work);
            assert_ne!(work, orig, "cipher {mode:?} must transform plaintext");
            sk.decrypt_sector(0x4000, &mut work);
            assert_eq!(work, orig, "cipher {mode:?} roundtrip failed");
        }

        let raw: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let pw_str = encode_recovery_password_from_bytes(&raw);
        assert_eq!(parse_recovery_password(&pw_str).unwrap(), raw);
        let flip = if pw_str.ends_with('1') { '2' } else { '1' };
        let bad_pw = format!("{}{}", &pw_str[..pw_str.len() - 1], flip);
        assert!(parse_recovery_password(&bad_pw).is_err());
    }

    #[test]
    fn synthetic_bitlocker_unlock_recovery_password_and_fvek() {
        let mut plain = vec![0u8; 64 * 512];
        plain[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        plain[3..11].copy_from_slice(b"MSDOS5.0");
        plain[510] = 0x55;
        plain[511] = 0xAA;
        let marker_off = 20 * 512 + 123;
        plain[marker_off..marker_off + 24].copy_from_slice(b"SECRET_BITLOCKER_PAYLOAD");

        let rec_raw: [u8; 16] = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 1, 2, 3, 4, 5, 6, 7, 8];
        let rec_str = encode_recovery_password_from_bytes(&rec_raw);
        let fvek: Vec<u8> = (0x10..0x50u8).collect();
        let vol_bytes = build_synthetic_bitlocker_volume(
            &plain,
            BitLockerCipherMode::XtsAes256,
            &rec_raw,
            &fvek,
        );
        let dev: Arc<dyn VirtualBlockDevice> = Arc::new(MemTestDev::new(vol_bytes));

        // Wrong recovery password must reject with CCM MAC mismatch
        let bad = BitLockerBlockDevice::open(
            Arc::clone(&dev),
            0,
            dev.logical_size(),
            Some(0),
            &BitLockerCredential {
                recovery_password: Some("000000-000000-000000-000000-000000-000000-000000-000000".to_string()),
                ..Default::default()
            },
        );
        assert!(bad.is_err());

        // Unlock with 48-digit recovery password
        let unlocked = BitLockerBlockDevice::open(
            Arc::clone(&dev),
            0,
            dev.logical_size(),
            Some(0),
            &BitLockerCredential {
                recovery_password: Some(rec_str),
                ..Default::default()
            },
        )
        .unwrap();
        let mut boot = [0u8; 512];
        unlocked.read_exact_at(0, &mut boot).unwrap();
        assert_eq!(&boot[3..11], b"MSDOS5.0");
        assert_eq!(boot[510], 0x55);
        let mut secret = [0u8; 24];
        unlocked.read_exact_at(marker_off as u64, &mut secret).unwrap();
        assert_eq!(&secret, b"SECRET_BITLOCKER_PAYLOAD");

        // Unlock with direct FVEK hex
        let unlocked_fvek = BitLockerBlockDevice::open(
            dev,
            0,
            64 * 512,
            Some(0),
            &BitLockerCredential {
                fvek_hex: Some(hex::encode(&fvek)),
                ..Default::default()
            },
        )
        .unwrap();
        let mut secret2 = [0u8; 24];
        unlocked_fvek.read_exact_at(marker_off as u64, &mut secret2).unwrap();
        assert_eq!(&secret2, b"SECRET_BITLOCKER_PAYLOAD");
    }
}
