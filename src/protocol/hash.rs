use std::fmt;
use std::str::FromStr;

use crate::error::ProxyError;

/// Total number of hash slots in Redis Cluster.
pub const CLUSTER_SLOTS: u16 = 16384;

/// Supported key hashing algorithms for sharded standalone server pools and cluster routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HashAlgo {
    /// Redis Cluster standard CRC16-XMODEM (polynomial 0x1021, init 0).
    #[default]
    Crc16,
    /// Predixy numeric prefix hash (`atol` compatible).
    Atol,
    /// 64-bit FNV-1a hash.
    Fnv1a64,
    /// IEEE 802.3 CRC32 hash.
    Crc32,
    /// 64-bit MurmurHash2 (MurmurHash64A).
    Murmur,
}

impl HashAlgo {
    /// Parse a hash algorithm name (ASCII case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "crc16" => Some(Self::Crc16),
            "atol" => Some(Self::Atol),
            "fnv1a" | "fnv1a64" | "fnv1a_64" => Some(Self::Fnv1a64),
            "crc32" => Some(Self::Crc32),
            "murmur" | "murmur2" | "murmur64" | "murmur64a" => Some(Self::Murmur),
            _ => None,
        }
    }

    /// Canonical lowercase name of the algorithm.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Crc16 => "crc16",
            Self::Atol => "atol",
            Self::Fnv1a64 => "fnv1a64",
            Self::Crc32 => "crc32",
            Self::Murmur => "murmur",
        }
    }
}

impl FromStr for HashAlgo {
    type Err = ProxyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| ProxyError::Config(format!("未知哈希算法: {}", s)))
    }
}

impl fmt::Display for HashAlgo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Extract the hash-tagged substring from `key` according to Redis Cluster / Predixy rules.
///
/// When `tag` has at least two non-zero bytes `[open, close]` (typically `b"{}"`):
/// - Finds the first occurrence of `open`.
/// - Finds the first occurrence of `close` after `open`.
/// - If there is at least one byte between them, returns that subslice.
/// - Otherwise returns the entire `key`.
pub fn extract_hash_tag<'a>(key: &'a [u8], tag: Option<&[u8]>) -> &'a [u8] {
    let Some(t) = tag else {
        return key;
    };
    if t.len() < 2 || t[0] == 0 || t[1] == 0 {
        return key;
    }
    let open = t[0];
    let close = t[1];

    let Some(start) = key.iter().position(|&b| b == open) else {
        return key;
    };
    let rest = &key[start + 1..];
    let Some(end) = rest.iter().position(|&b| b == close) else {
        return key;
    };
    if end == 0 {
        return key;
    }
    &rest[..end]
}

/// Standard Redis Cluster CRC16-XMODEM lookup table (polynomial 0x1021, MSB-first).
#[rustfmt::skip]
const CRC16_TAB: [u16; 256] = [
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
    0x8108, 0x9129, 0xa14a, 0xb16b, 0xc18c, 0xd1ad, 0xe1ce, 0xf1ef,
    0x1231, 0x0210, 0x3273, 0x2252, 0x52b5, 0x4294, 0x72f7, 0x62d6,
    0x9339, 0x8318, 0xb37b, 0xa35a, 0xd3bd, 0xc39c, 0xf3ff, 0xe3de,
    0x2462, 0x3443, 0x0420, 0x1401, 0x64e6, 0x74c7, 0x44a4, 0x5485,
    0xa56a, 0xb54b, 0x8528, 0x9509, 0xe5ee, 0xf5cf, 0xc5ac, 0xd58d,
    0x3653, 0x2672, 0x1611, 0x0630, 0x76d7, 0x66f6, 0x5695, 0x46b4,
    0xb75b, 0xa77a, 0x9719, 0x8738, 0xf7df, 0xe7fe, 0xd79d, 0xc7bc,
    0x48c4, 0x58e5, 0x6886, 0x78a7, 0x0840, 0x1861, 0x2802, 0x3823,
    0xc9cc, 0xd9ed, 0xe98e, 0xf9af, 0x8948, 0x9969, 0xa90a, 0xb92b,
    0x5af5, 0x4ad4, 0x7ab7, 0x6a96, 0x1a71, 0x0a50, 0x3a33, 0x2a12,
    0xdbfd, 0xcbdc, 0xfbbf, 0xeb9e, 0x9b79, 0x8b58, 0xbb3b, 0xab1a,
    0x6ca6, 0x7c87, 0x4ce4, 0x5cc5, 0x2c22, 0x3c03, 0x0c60, 0x1c41,
    0xedae, 0xfd8f, 0xcdec, 0xddcd, 0xad2a, 0xbd0b, 0x8d68, 0x9d49,
    0x7e97, 0x6eb6, 0x5ed5, 0x4ef4, 0x3e13, 0x2e32, 0x1e51, 0x0e70,
    0xff9f, 0xefbe, 0xdfdd, 0xcffc, 0xbf1b, 0xaf3a, 0x9f59, 0x8f78,
    0x9188, 0x81a9, 0xb1ca, 0xa1eb, 0xd10c, 0xc12d, 0xf14e, 0xe16f,
    0x1080, 0x00a1, 0x30c2, 0x20e3, 0x5004, 0x4025, 0x7046, 0x6067,
    0x83b9, 0x9398, 0xa3fb, 0xb3da, 0xc33d, 0xd31c, 0xe37f, 0xf35e,
    0x02b1, 0x1290, 0x22f3, 0x32d2, 0x4235, 0x5214, 0x6277, 0x7256,
    0xb5ea, 0xa5cb, 0x95a8, 0x8589, 0xf56e, 0xe54f, 0xd52c, 0xc50d,
    0x34e2, 0x24c3, 0x14a0, 0x0481, 0x7466, 0x6447, 0x5424, 0x4405,
    0xa7db, 0xb7fa, 0x8799, 0x97b8, 0xe75f, 0xf77e, 0xc71d, 0xd73c,
    0x26d3, 0x36f2, 0x0691, 0x16b0, 0x6657, 0x7676, 0x4615, 0x5634,
    0xd94c, 0xc96d, 0xf90e, 0xe92f, 0x99c8, 0x89e9, 0xb98a, 0xa9ab,
    0x5844, 0x4865, 0x7806, 0x6827, 0x18c0, 0x08e1, 0x3882, 0x28a3,
    0xcb7d, 0xdb5c, 0xeb3f, 0xfb1e, 0x8bf9, 0x9bd8, 0xabbb, 0xbb9a,
    0x4a75, 0x5a54, 0x6a37, 0x7a16, 0x0af1, 0x1ad0, 0x2ab3, 0x3a92,
    0xfd2e, 0xed0f, 0xdd6c, 0xcd4d, 0xbdaa, 0xad8b, 0x9de8, 0x8dc9,
    0x7c26, 0x6c07, 0x5c64, 0x4c45, 0x3ca2, 0x2c83, 0x1ce0, 0x0cc1,
    0xef1f, 0xff3e, 0xcf5d, 0xdf7c, 0xaf9b, 0xbfba, 0x8fd9, 0x9ff8,
    0x6e17, 0x7e36, 0x4e55, 0x5e74, 0x2e93, 0x3eb2, 0x0ed1, 0x1ef0,
];

/// Compute the Redis Cluster standard CRC16-XMODEM checksum (polynomial `0x1021`, init `0`).
pub const fn crc16_redis(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    let mut i = 0;
    while i < data.len() {
        let idx = ((crc >> 8) ^ (data[i] as u16)) & 0x00FF;
        crc = (crc << 8) ^ CRC16_TAB[idx as usize];
        i += 1;
    }
    crc
}

/// Generate the IEEE 802.3 CRC32 lookup table at compile time.
const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TAB: [u32; 256] = build_crc32_table();

/// Compute standard IEEE CRC32 checksum (equivalent to zlib/ISO-HDLC).
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        let idx = ((crc ^ (data[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TAB[idx];
        i += 1;
    }
    !crc
}

/// Compute 64-bit FNV-1a hash.
pub const fn fnv1a_64(data: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = OFFSET_BASIS;
    let mut i = 0;
    while i < data.len() {
        hash ^= data[i] as u64;
        hash = hash.wrapping_mul(PRIME);
        i += 1;
    }
    hash
}

/// Compute deterministic 64-bit MurmurHash2 (MurmurHash64A).
pub fn murmur64a(data: &[u8], seed: u64) -> u64 {
    const M: u64 = 0xc6a4_a793_5bd1_e995;
    const R: u32 = 47;

    let len = data.len();
    let mut h = seed ^ ((len as u64).wrapping_mul(M));

    let chunks = len / 8;
    for i in 0..chunks {
        let off = i * 8;
        let mut k = u64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ]);
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);
        h ^= k;
        h = h.wrapping_mul(M);
    }

    let tail = &data[chunks * 8..];
    if !tail.is_empty() {
        for (idx, &byte) in tail.iter().enumerate() {
            h ^= (byte as u64) << (idx * 8);
        }
        h = h.wrapping_mul(M);
    }

    h ^= h >> R;
    h = h.wrapping_mul(M);
    h ^= h >> R;
    h
}

/// Parse an integer prefix from `data` similar to Predixy's `Hash::atol`,
/// safely handling empty inputs and avoiding negative modulo indexing issues.
pub const fn atol_hash(data: &[u8]) -> u64 {
    if data.is_empty() {
        return 0;
    }
    let mut i = if data[0] == b'+' || data[0] == b'-' {
        1
    } else {
        0
    };
    let mut acc: u64 = 0;
    while i < data.len() {
        let b = data[i];
        if b >= b'0' && b <= b'9' {
            acc = acc.wrapping_mul(10).wrapping_add((b - b'0') as u64);
            i += 1;
        } else {
            break;
        }
    }
    acc
}

/// Compute key hash using the specified algorithm and optional hash-tag delimiters (e.g. `Some(b"{}")`).
pub fn hash_key(algo: HashAlgo, key: &[u8], tag: Option<&[u8]>) -> u64 {
    let target = extract_hash_tag(key, tag);
    match algo {
        HashAlgo::Crc16 => crc16_redis(target) as u64,
        HashAlgo::Atol => atol_hash(target),
        HashAlgo::Fnv1a64 => fnv1a_64(target),
        HashAlgo::Crc32 => crc32_ieee(target) as u64,
        HashAlgo::Murmur => murmur64a(target, 0),
    }
}

/// Compute the Redis Cluster slot (`0..16384`) for `key`, respecting `{...}` hash tags.
#[inline]
pub fn key_slot(key: &[u8]) -> u16 {
    let target = extract_hash_tag(key, Some(b"{}"));
    crc16_redis(target) % CLUSTER_SLOTS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_hash_tag_rules() {
        assert_eq!(extract_hash_tag(b"user:{123}:profile", Some(b"{}")), b"123");
        assert_eq!(extract_hash_tag(b"{user}:123", Some(b"{}")), b"user");
        assert_eq!(extract_hash_tag(b"foo{}{bar}", Some(b"{}")), b"foo{}{bar}");
        assert_eq!(extract_hash_tag(b"foo{{bar}}zap", Some(b"{}")), b"{bar");
        assert_eq!(extract_hash_tag(b"foo{bar}{zap}", Some(b"{}")), b"bar");
        assert_eq!(extract_hash_tag(b"foo{bar", Some(b"{}")), b"foo{bar");
        assert_eq!(extract_hash_tag(b"{}", Some(b"{}")), b"{}");
        assert_eq!(extract_hash_tag(b"", Some(b"{}")), b"");
        assert_eq!(extract_hash_tag(b"user:{123}", None), b"user:{123}");
        assert_eq!(extract_hash_tag(b"user:{123}", Some(b"")), b"user:{123}");
        assert_eq!(extract_hash_tag(b"user:[123]:x", Some(b"[]")), b"123");
        assert_eq!(extract_hash_tag(b"user:{123}", Some(b"\0\0")), b"user:{123}");
    }

    #[test]
    fn test_crc16_redis_standard_vectors() {
        assert_eq!(crc16_redis(b""), 0x0000);
        assert_eq!(crc16_redis(b"123456789"), 0x31c3);
        assert_eq!(crc16_redis(b"foo"), 0xaf96);
        assert_eq!(crc16_redis(b"bar"), 0x93c5);
        assert_eq!(crc16_redis(b"hello"), 0xc362);
    }

    #[test]
    fn test_key_slot_standard_vectors() {
        assert_eq!(key_slot(b"123456789"), 12739);
        assert_eq!(key_slot(b"foo"), 12182);
        assert_eq!(key_slot(b"{foo}"), 12182);
        assert_eq!(key_slot(b"prefix:{foo}:suffix"), 12182);
        assert_eq!(key_slot(b"bar"), 5061);
        assert_eq!(key_slot(b"hello"), 866);
        assert_eq!(key_slot(b"key:{user1}:val"), 8106);
        assert_eq!(key_slot(b"user1"), 8106);
        assert_eq!(key_slot(b"foo{}{bar}"), 8363);
        assert_eq!(key_slot(b"foo{{bar}}zap"), 4015);
    }

    #[test]
    fn test_hash_algorithms() {
        assert_eq!(hash_key(HashAlgo::Crc16, b"foo", None), 0xaf96);
        assert_eq!(hash_key(HashAlgo::Crc16, b"a:{foo}:b", Some(b"{}")), 0xaf96);

        assert_eq!(hash_key(HashAlgo::Atol, b"12345", None), 12345);
        assert_eq!(hash_key(HashAlgo::Atol, b"+42", None), 42);
        assert_eq!(hash_key(HashAlgo::Atol, b"-42", None), 42);
        assert_eq!(hash_key(HashAlgo::Atol, b"99abc", None), 99);
        assert_eq!(hash_key(HashAlgo::Atol, b"abc", None), 0);
        assert_eq!(hash_key(HashAlgo::Atol, b"", None), 0);
        assert_eq!(hash_key(HashAlgo::Atol, b"user:{789}:name", Some(b"{}")), 789);

        assert_eq!(hash_key(HashAlgo::Fnv1a64, b"", None), 0xcbf2_9ce4_8422_2325);
        assert_eq!(hash_key(HashAlgo::Fnv1a64, b"foo", None), 0xdcb2_7518_fed9_d577);
        assert_eq!(hash_key(HashAlgo::Fnv1a64, b"hello", None), 0xa430_d846_80aa_bd0b);

        assert_eq!(hash_key(HashAlgo::Crc32, b"", None), 0x0000_0000);
        assert_eq!(hash_key(HashAlgo::Crc32, b"123456789", None), 0xcbf4_3926);
        assert_eq!(hash_key(HashAlgo::Crc32, b"hello", None), 0x3610_a686);

        // MurmurHash64A determinism and tag support
        let m1 = hash_key(HashAlgo::Murmur, b"user:{abc}:1", Some(b"{}"));
        let m2 = hash_key(HashAlgo::Murmur, b"abc", None);
        assert_eq!(m1, m2);
        assert_ne!(hash_key(HashAlgo::Murmur, b"abc", None), hash_key(HashAlgo::Murmur, b"abd", None));
    }

    #[test]
    fn test_hash_algo_parse() {
        assert_eq!(HashAlgo::parse("CRC16"), Some(HashAlgo::Crc16));
        assert_eq!(HashAlgo::parse("atol"), Some(HashAlgo::Atol));
        assert_eq!(HashAlgo::parse("fnv1a64"), Some(HashAlgo::Fnv1a64));
        assert_eq!(HashAlgo::parse("CRC32"), Some(HashAlgo::Crc32));
        assert_eq!(HashAlgo::parse("Murmur"), Some(HashAlgo::Murmur));
        assert_eq!(HashAlgo::parse("unknown"), None);
        assert!("invalid".parse::<HashAlgo>().is_err());
    }
}
