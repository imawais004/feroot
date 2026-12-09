//! Verifiable Secret Sharing (Shamir over GF(2^8) + SHA3-256 Share Commitments)
//! for HSM Master Recovery KEK Quorum Unseal.
//!
//! All secret material and shares implement `ZeroizeOnDrop` so recovered HSM Master KEKs
//! are wiped deterministically immediately after emergency unseal.

use crate::BreakGlassError;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// AES-Rijndael irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (0x11B) for GF(256).
const GF256_POLY: u16 = 0x11B;

/// Ephemeral secret buffer zeroized automatically when dropped.
#[derive(Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct RecoveredSecret(pub Vec<u8>);

impl std::fmt::Debug for RecoveredSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveredSecret(<REDACTED>)")
    }
}

/// Custodian secret share with non-zero x-coordinate (`1..=n`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustodianVssShare {
    pub index: u8,
    pub threshold_t: u8,
    pub total_n: u8,
    pub y_bytes: Vec<u8>,
}

impl std::fmt::Debug for CustodianVssShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodianVssShare")
            .field("index", &self.index)
            .field("threshold_t", &self.threshold_t)
            .field("total_n", &self.total_n)
            .field("y_bytes", &"<REDACTED>")
            .finish()
    }
}

/// Public verification manifest published during the Split ceremony so any custodian
/// or coordinator can verify share authenticity before attempting HSM recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VssVerificationManifest {
    pub threshold_t: u8,
    pub total_n: u8,
    pub secret_len: usize,
    /// Map of `(share_index, SHA3-256(domain || index || y_bytes))` commitments.
    pub share_commitments: Vec<(u8, [u8; 32])>,
    /// SHA3-256 commitment to the original secret (`SHA3-256("vss-secret" || secret)`).
    pub secret_commitment: [u8; 32],
}

fn share_commitment(index: u8, y_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"feroot-vss-share-v1");
    h.update([index]);
    h.update(y_bytes);
    h.finalize().into()
}

fn secret_commitment(secret: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"feroot-vss-secret-v1");
    h.update(secret);
    h.finalize().into()
}

/// Constant-time multiplication in GF(2^8) modulo 0x11B.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        let carry = a & 0x80;
        a <<= 1;
        let poly_mask = 0u8.wrapping_sub(carry >> 7);
        a ^= (GF256_POLY as u8) & poly_mask;
        b >>= 1;
    }
    acc
}

/// Multiplicative inverse in GF(2^8) via Fermat's Little Theorem (`a^254`) in constant time.
fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(exp & 1);
        let prod = gf_mul(res, base);
        res = (res & !mask) | (prod & mask);
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

/// Splits `secret` (e.g., 32-byte HSM Master Recovery KEK) into `total_n` verifiable shares
/// requiring any `threshold_t` valid shares to reconstruct.
pub fn split_verifiable_secret(
    secret: &[u8],
    threshold_t: u8,
    total_n: u8,
) -> Result<(Vec<CustodianVssShare>, VssVerificationManifest), BreakGlassError> {
    if threshold_t < 2 || threshold_t > total_n || secret.is_empty() {
        return Err(BreakGlassError::InvalidQuorumParams {
            t: u16::from(threshold_t),
            n: u16::from(total_n),
        });
    }

    let mut share_buffers: Vec<Vec<u8>> = (0..total_n)
        .map(|_| Vec::with_capacity(secret.len()))
        .collect();
    let mut coeffs = vec![0u8; usize::from(threshold_t)];

    for &secret_byte in secret {
        coeffs[0] = secret_byte;
        rand::rngs::OsRng.fill_bytes(&mut coeffs[1..]);

        for x_idx in 1..=total_n {
            // Horner evaluation f(x) in GF(256)
            let mut y = 0u8;
            for &c in coeffs.iter().rev() {
                y = gf_mul(y, x_idx) ^ c;
            }
            share_buffers[usize::from(x_idx - 1)].push(y);
        }
    }
    coeffs.zeroize();

    let mut shares = Vec::with_capacity(usize::from(total_n));
    let mut commitments = Vec::with_capacity(usize::from(total_n));
    for (idx, buf) in share_buffers.into_iter().enumerate() {
        let index = (idx as u8) + 1;
        let comm = share_commitment(index, &buf);
        commitments.push((index, comm));
        shares.push(CustodianVssShare {
            index,
            threshold_t,
            total_n,
            y_bytes: buf,
        });
    }

    let manifest = VssVerificationManifest {
        threshold_t,
        total_n,
        secret_len: secret.len(),
        share_commitments: commitments,
        secret_commitment: secret_commitment(secret),
    };

    Ok((shares, manifest))
}

/// Verifies every submitted custodian share against the published `VssVerificationManifest`
/// and reconstructs the original secret via Lagrange interpolation at `x = 0` in GF(256).
pub fn recover_verifiable_secret(
    shares: &[CustodianVssShare],
    manifest: &VssVerificationManifest,
) -> Result<RecoveredSecret, BreakGlassError> {
    if shares.len() < usize::from(manifest.threshold_t) {
        return Err(BreakGlassError::InsufficientQuorum {
            required: usize::from(manifest.threshold_t),
            provided: shares.len(),
        });
    }

    let mut seen = HashSet::new();
    for share in shares {
        if !seen.insert(share.index) {
            return Err(BreakGlassError::DuplicateShareIndex(share.index));
        }
        if share.y_bytes.len() != manifest.secret_len {
            return Err(BreakGlassError::ShareCommitmentMismatch(share.index));
        }
        let expected_comm = manifest
            .share_commitments
            .iter()
            .find(|(idx, _)| *idx == share.index)
            .map(|(_, c)| c)
            .ok_or(BreakGlassError::ShareCommitmentMismatch(share.index))?;
        let actual_comm = share_commitment(share.index, &share.y_bytes);
        if !bool::from(actual_comm.ct_eq(expected_comm)) {
            return Err(BreakGlassError::ShareCommitmentMismatch(share.index));
        }
    }

    let active = &shares[..usize::from(manifest.threshold_t)];
    let mut recovered = vec![0u8; manifest.secret_len];

    // Precompute Lagrange basis weights L_j(0) in GF(256)
    let mut weights = Vec::with_capacity(active.len());
    for (j, sj) in active.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (m, sm) in active.iter().enumerate() {
            if j != m {
                // In GF(2^8), 0 - x_m == x_m and x_j - x_m == x_j ^ x_m
                num = gf_mul(num, sm.index);
                den = gf_mul(den, sj.index ^ sm.index);
            }
        }
        weights.push(gf_mul(num, gf_inv(den)));
    }

    for byte_pos in 0..manifest.secret_len {
        let mut acc = 0u8;
        for (j, sj) in active.iter().enumerate() {
            acc ^= gf_mul(sj.y_bytes[byte_pos], weights[j]);
        }
        recovered[byte_pos] = acc;
    }

    let actual_secret_comm = secret_commitment(&recovered);
    if !bool::from(actual_secret_comm.ct_eq(&manifest.secret_commitment)) {
        recovered.zeroize();
        return Err(BreakGlassError::ShareCommitmentMismatch(0));
    }

    Ok(RecoveredSecret(recovered))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vss_3_of_5_recovery_and_tamper_detection() {
        let master_kek = [0xA5u8; 32];
        let (shares, manifest) = split_verifiable_secret(&master_kek, 3, 5).unwrap();

        // Any 3 shares (e.g., 2, 4, 5) recover the exact 32-byte Master KEK
        let subset = vec![shares[1].clone(), shares[3].clone(), shares[4].clone()];
        let recovered = recover_verifiable_secret(&subset, &manifest).unwrap();
        assert_eq!(recovered.0.as_slice(), &master_kek);

        // Fewer than 3 shares MUST fail
        assert!(recover_verifiable_secret(&shares[..2], &manifest).is_err());

        // Corrupted share MUST be caught by commitment verification
        let mut tampered = shares[0].clone();
        tampered.y_bytes[0] ^= 0x01;
        let bad_subset = vec![tampered, shares[2].clone(), shares[4].clone()];
        assert!(recover_verifiable_secret(&bad_subset, &manifest).is_err());
    }
}
