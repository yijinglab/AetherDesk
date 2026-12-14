//! Pure-Rust binary differential update container (`AEPATCH1`).
//!
//! Layout (92-byte fixed header + compressed `bidiff` stream):
//! - `[0..8]`:   Magic `b"AEPATCH1"`
//! - `[8]`:      Algorithm ID (`1` = `bidiff` 1.0 + Brotli RFC 7932)
//! - `[9]`:      Reserved (`0`)
//! - `[10..12]`: Flags (`u16` LE, `0`)
//! - `[12..20]`: Source binary byte length `from_size` (`u64` LE)
//! - `[20..28]`: Target binary byte length `to_size` (`u64` LE)
//! - `[28..60]`: Source binary SHA-256 digest (`from_sha256`)
//! - `[60..92]`: Target binary SHA-256 digest (`to_sha256`)
//! - `[92..]`:   Brotli-compressed `bidiff` payload

use aether_crypto::{
    constant_time_eq_32, sha256_digest, DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI,
};
use std::io::{Cursor, Read};
use thiserror::Error;

pub const PATCH_MAGIC: &[u8; 8] = b"AEPATCH1";
pub const PATCH_HEADER_LEN: usize = 92;
pub const ALGO_BIDIFF_BROTLI: u8 = 1;
pub const DEFAULT_BROTLI_QUALITY: u32 = 6;
pub const DEFAULT_BROTLI_LGWIN: u32 = 22;

/// Identifier written into `ReleaseDeltaEntry::format` for patches produced by this crate.
pub const PATCH_FORMAT_ID: &str = DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI;

#[derive(Debug, Error)]
pub enum DeltaError {
    #[error("patch too small or truncated header ({0} bytes)")]
    TruncatedHeader(usize),
    #[error("invalid patch magic (expected AEPATCH1)")]
    InvalidMagic,
    #[error("unsupported patch algorithm id {0}")]
    UnsupportedAlgorithm(u8),
    #[error("unsupported patch header flags (reserved={0}, flags={1})")]
    UnsupportedFlags(u8, u16),
    #[error("invalid input/output size: {0}")]
    InvalidSize(String),
    #[error("source binary size mismatch (actual {actual}, patch expects {expected})")]
    BaseSizeMismatch { actual: u64, expected: u64 },
    #[error("source binary SHA-256 mismatch (actual {actual}, patch expects {expected})")]
    BaseHashMismatch { actual: String, expected: String },
    #[error("reconstructed binary size mismatch (actual {actual}, patch expects {expected})")]
    OutputSizeMismatch { actual: u64, expected: u64 },
    #[error("reconstructed binary SHA-256 mismatch (actual {actual}, patch expects {expected})")]
    OutputHashMismatch { actual: String, expected: String },
    #[error("patch decode failed: {0}")]
    DecodeFailed(String),
    #[error("I/O error during delta operation: {0}")]
    Io(#[from] std::io::Error),
}

/// Fixed 92-byte self-describing header at the start of every `.aetherpatch` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchHeader {
    pub algorithm: u8,
    pub from_size: u64,
    pub to_size: u64,
    pub from_sha256: [u8; 32],
    pub to_sha256: [u8; 32],
}

impl PatchHeader {
    /// Parses and validates the 92-byte `AEPATCH1` header from `patch_bytes`.
    pub fn parse(patch_bytes: &[u8]) -> Result<Self, DeltaError> {
        if patch_bytes.len() < PATCH_HEADER_LEN {
            return Err(DeltaError::TruncatedHeader(patch_bytes.len()));
        }
        if &patch_bytes[0..8] != PATCH_MAGIC {
            return Err(DeltaError::InvalidMagic);
        }
        let algorithm = patch_bytes[8];
        if algorithm != ALGO_BIDIFF_BROTLI {
            return Err(DeltaError::UnsupportedAlgorithm(algorithm));
        }
        let reserved = patch_bytes[9];
        let flags = u16::from_le_bytes([patch_bytes[10], patch_bytes[11]]);
        if reserved != 0 || flags != 0 {
            return Err(DeltaError::UnsupportedFlags(reserved, flags));
        }

        let from_size = u64::from_le_bytes(patch_bytes[12..20].try_into().unwrap());
        let to_size = u64::from_le_bytes(patch_bytes[20..28].try_into().unwrap());
        let mut from_sha256 = [0u8; 32];
        from_sha256.copy_from_slice(&patch_bytes[28..60]);
        let mut to_sha256 = [0u8; 32];
        to_sha256.copy_from_slice(&patch_bytes[60..92]);

        Ok(Self {
            algorithm,
            from_size,
            to_size,
            from_sha256,
            to_sha256,
        })
    }

    /// Appends the 92-byte serialized header to `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.reserve(PATCH_HEADER_LEN);
        out.extend_from_slice(PATCH_MAGIC);
        out.push(self.algorithm);
        out.push(0u8); // reserved
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&self.from_size.to_le_bytes());
        out.extend_from_slice(&self.to_size.to_le_bytes());
        out.extend_from_slice(&self.from_sha256);
        out.extend_from_slice(&self.to_sha256);
    }
}

/// Applies an `AEPATCH1` delta patch to `old_bytes` in memory with strict pre-check of source
/// size + SHA-256, hard decompression/output size cap (`max_output_size`), and post-check of
/// reconstructed target size + SHA-256.
pub fn apply_patch(
    old_bytes: &[u8],
    patch_bytes: &[u8],
    max_output_size: u64,
) -> Result<Vec<u8>, DeltaError> {
    let header = PatchHeader::parse(patch_bytes)?;

    if header.from_size == 0 {
        return Err(DeltaError::InvalidSize("header from_size is zero".into()));
    }
    if header.to_size == 0 || header.to_size > max_output_size {
        return Err(DeltaError::InvalidSize(format!(
            "header to_size {} out of allowed range 1..={}",
            header.to_size, max_output_size
        )));
    }
    if old_bytes.len() as u64 != header.from_size {
        return Err(DeltaError::BaseSizeMismatch {
            actual: old_bytes.len() as u64,
            expected: header.from_size,
        });
    }

    let actual_from_sha256 = sha256_digest(old_bytes);
    if !constant_time_eq_32(&actual_from_sha256, &header.from_sha256) {
        return Err(DeltaError::BaseHashMismatch {
            actual: hex::encode(actual_from_sha256),
            expected: hex::encode(header.from_sha256),
        });
    }

    let payload = &patch_bytes[PATCH_HEADER_LEN..];
    if payload.is_empty() {
        return Err(DeltaError::DecodeFailed("empty compressed patch payload".into()));
    }

    let target_len = usize::try_from(header.to_size).map_err(|_| {
        DeltaError::InvalidSize(format!(
            "target size {} exceeds platform usize",
            header.to_size
        ))
    })?;

    let decompressor = brotli_decompressor::Decompressor::new(payload, 64 * 1024);
    let patch_reader = bipatch::Reader::new(decompressor, Cursor::new(old_bytes))
        .map_err(|e| DeltaError::DecodeFailed(e.to_string()))?;

    // Cap reading at `to_size + 1` bytes so a maliciously crafted patch can never exhaust RAM.
    let mut bounded = patch_reader.take(header.to_size.saturating_add(1));
    let mut reconstructed = Vec::with_capacity(target_len);
    bounded.read_to_end(&mut reconstructed)?;

    if reconstructed.len() as u64 != header.to_size {
        return Err(DeltaError::OutputSizeMismatch {
            actual: reconstructed.len() as u64,
            expected: header.to_size,
        });
    }

    let actual_to_sha256 = sha256_digest(&reconstructed);
    if !constant_time_eq_32(&actual_to_sha256, &header.to_sha256) {
        return Err(DeltaError::OutputHashMismatch {
            actual: hex::encode(actual_to_sha256),
            expected: hex::encode(header.to_sha256),
        });
    }

    Ok(reconstructed)
}

/// Generates an `AEPATCH1` (`bidiff` + Brotli) binary delta patch transforming `old_bytes` into
/// `new_bytes` using the default Brotli compression quality (`6`).
#[cfg(any(feature = "diff", test))]
pub fn create_patch(old_bytes: &[u8], new_bytes: &[u8]) -> Result<Vec<u8>, DeltaError> {
    create_patch_with_quality(old_bytes, new_bytes, DEFAULT_BROTLI_QUALITY)
}

/// Generates an `AEPATCH1` (`bidiff` + Brotli) binary delta patch with explicit Brotli quality
/// (`1..=11`, higher = smaller patch and slower generation).
#[cfg(any(feature = "diff", test))]
pub fn create_patch_with_quality(
    old_bytes: &[u8],
    new_bytes: &[u8],
    brotli_quality: u32,
) -> Result<Vec<u8>, DeltaError> {
    if old_bytes.is_empty() {
        return Err(DeltaError::InvalidSize("source binary is empty".into()));
    }
    if new_bytes.is_empty() {
        return Err(DeltaError::InvalidSize("target binary is empty".into()));
    }

    let header = PatchHeader {
        algorithm: ALGO_BIDIFF_BROTLI,
        from_size: old_bytes.len() as u64,
        to_size: new_bytes.len() as u64,
        from_sha256: sha256_digest(old_bytes),
        to_sha256: sha256_digest(new_bytes),
    };

    let mut out = Vec::with_capacity(PATCH_HEADER_LEN + (new_bytes.len() / 8).max(1024));
    header.write_to(&mut out);

    let quality = brotli_quality.clamp(1, 11);
    let mut compressor =
        brotli::CompressorWriter::new(out, 64 * 1024, quality, DEFAULT_BROTLI_LGWIN);
    bidiff::simple_diff(old_bytes, new_bytes, &mut compressor)?;
    let finalized = compressor.finish()?;
    Ok(finalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aepatch1_roundtrip_compression_and_tamper_rejection() {
        // Simulate a 512 KiB executable where a small function shifted offsets in the middle.
        let mut old_bin = vec![0u8; 512 * 1024];
        for (i, b) in old_bin.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31).wrapping_add(i >> 7)) & 0xFF) as u8;
        }
        let mut new_bin = Vec::with_capacity(old_bin.len() + 1024);
        new_bin.extend_from_slice(&old_bin[..200_000]);
        new_bin.extend_from_slice(&[0x90u8; 256]); // inserted function body shifting tail offsets
        new_bin.extend_from_slice(&old_bin[200_000..]);
        // Mutate a few scattered relative CALL/RIP-relative bytes.
        for off in [1024usize, 4096, 120_000, 350_000, 500_000] {
            new_bin[off] = new_bin[off].wrapping_add(0x10);
        }

        let patch = create_patch(&old_bin, &new_bin).unwrap();
        // Delta patch must be dramatically smaller than the 512 KiB target binary.
        assert!(
            patch.len() < new_bin.len() / 10,
            "expected compact delta patch, got {} bytes for {} byte target",
            patch.len(),
            new_bin.len()
        );

        let parsed = PatchHeader::parse(&patch).unwrap();
        assert_eq!(parsed.from_size, old_bin.len() as u64);
        assert_eq!(parsed.to_size, new_bin.len() as u64);

        let rebuilt = apply_patch(&old_bin, &patch, 4 * 1024 * 1024).unwrap();
        assert_eq!(rebuilt, new_bin);

        // Wrong base binary must be rejected immediately by SHA-256 pre-check.
        let mut wrong_old = old_bin.clone();
        wrong_old[1234] ^= 0xFF;
        assert!(matches!(
            apply_patch(&wrong_old, &patch, 4 * 1024 * 1024),
            Err(DeltaError::BaseHashMismatch { .. })
        ));

        // Output size cap (anti-zip-bomb) must reject oversized targets before decompression.
        assert!(matches!(
            apply_patch(&old_bin, &patch, 1024),
            Err(DeltaError::InvalidSize(_))
        ));

        // Corrupting payload must fail decompression or post-reconstruction SHA-256 verification.
        let mut tampered_patch = patch.clone();
        let last = tampered_patch.len() - 1;
        tampered_patch[last] ^= 0xAA;
        assert!(apply_patch(&old_bin, &tampered_patch, 4 * 1024 * 1024).is_err());
    }
}
