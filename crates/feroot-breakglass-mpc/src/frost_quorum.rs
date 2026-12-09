//! FROST $t$-of-$n$ Distributed Key Generation (DKG) & 2-Round Threshold Signing.
//!
//! Uses Zcash Foundation's `frost-ed25519` so custodians jointly establish a Break-Glass
//! group verifying key via trustless Pedersen/Feldman DKG (`keys::dkg::part1/2/3`) and
//! cooperatively produce standard 64-byte Ed25519 threshold signatures without ever
//! reconstructing the signing private key.

use crate::BreakGlassError;
use frost_ed25519 as frost;
use rand::rngs::OsRng;
use std::collections::BTreeMap;

pub use frost::keys::{KeyPackage, PublicKeyPackage};
pub use frost::round1::{SigningCommitments, SigningNonces};
pub use frost::round2::SignatureShare;
pub use frost::{Identifier, Signature, SigningPackage, VerifyingKey};

/// Output of a trustless Distributed Key Generation (DKG) ceremony across `n` custodians.
#[derive(Debug, Clone)]
pub struct DkgCeremonyOutput {
    pub key_packages: BTreeMap<Identifier, KeyPackage>,
    pub public_key_package: PublicKeyPackage,
    pub threshold_t: u16,
    pub total_n: u16,
}

/// Runs a complete 3-round trustless FROST Distributed Key Generation (DKG) protocol
/// across `total_n` custodians with quorum threshold `threshold_t` (e.g., 3-of-5).
/// No trusted dealer ever sees the combined secret key.
pub fn run_trustless_dkg(
    threshold_t: u16,
    total_n: u16,
) -> Result<DkgCeremonyOutput, BreakGlassError> {
    if threshold_t < 2 || threshold_t > total_n {
        return Err(BreakGlassError::InvalidQuorumParams {
            t: threshold_t,
            n: total_n,
        });
    }

    let mut rng = OsRng;

    // --- DKG Round 1: Each custodian commits to a random degree-(t-1) polynomial ---
    let mut r1_secret_packages = BTreeMap::new();
    let mut r1_packages = BTreeMap::new();

    for i in 1..=total_n {
        let id = Identifier::try_from(i)
            .map_err(|e| BreakGlassError::FrostError(format!("identifier {i}: {e}")))?;
        let (secret_pkg, public_pkg) = frost::keys::dkg::part1(id, total_n, threshold_t, &mut rng)
            .map_err(|e| BreakGlassError::FrostError(format!("DKG part1 failed: {e}")))?;
        r1_secret_packages.insert(id, secret_pkg);
        r1_packages.insert(id, public_pkg);
    }

    // --- DKG Round 2: Each custodian distributes encrypted secret evaluations to peers ---
    let mut r2_secret_packages = BTreeMap::new();
    let mut r2_packages_for_recipient: BTreeMap<Identifier, BTreeMap<Identifier, _>> =
        BTreeMap::new();

    for (&sender_id, r1_secret) in &r1_secret_packages {
        let mut peer_r1 = r1_packages.clone();
        peer_r1.remove(&sender_id);

        let (r2_secret, r2_out) = frost::keys::dkg::part2(r1_secret.clone(), &peer_r1)
            .map_err(|e| BreakGlassError::FrostError(format!("DKG part2 failed: {e}")))?;
        r2_secret_packages.insert(sender_id, r2_secret);

        for (recipient_id, pkg) in r2_out {
            r2_packages_for_recipient
                .entry(recipient_id)
                .or_default()
                .insert(sender_id, pkg);
        }
    }

    // --- DKG Round 3: Each custodian verifies peer Feldman commitments & derives KeyPackage ---
    let mut key_packages = BTreeMap::new();
    let mut group_pubkey_package: Option<PublicKeyPackage> = None;

    for (&participant_id, r2_secret) in &r2_secret_packages {
        let mut peer_r1 = r1_packages.clone();
        peer_r1.remove(&participant_id);
        let received_r2 = r2_packages_for_recipient
            .get(&participant_id)
            .ok_or_else(|| BreakGlassError::FrostError("missing DKG round 2 shares".into()))?;

        let (key_pkg, pub_pkg) = frost::keys::dkg::part3(r2_secret, &peer_r1, received_r2)
            .map_err(|e| BreakGlassError::FrostError(format!("DKG part3 failed: {e}")))?;
        key_packages.insert(participant_id, key_pkg);
        group_pubkey_package = Some(pub_pkg);
    }

    let public_key_package = group_pubkey_package
        .ok_or_else(|| BreakGlassError::FrostError("DKG produced no public key package".into()))?;

    Ok(DkgCeremonyOutput {
        key_packages,
        public_key_package,
        threshold_t,
        total_n,
    })
}

/// Round 1 (Custodian side): Generates single-use hiding/binding nonces and public commitments.
pub fn custodian_round1_commit(key_package: &KeyPackage) -> (SigningNonces, SigningCommitments) {
    let mut rng = OsRng;
    frost::round1::commit(key_package.signing_share(), &mut rng)
}

/// Coordinator builds the canonical `SigningPackage` from >= t custodian commitments.
pub fn coordinator_build_signing_package(
    commitments: BTreeMap<Identifier, SigningCommitments>,
    message: &[u8],
    threshold_t: usize,
) -> Result<SigningPackage, BreakGlassError> {
    if commitments.len() < threshold_t {
        return Err(BreakGlassError::InsufficientQuorum {
            required: threshold_t,
            provided: commitments.len(),
        });
    }
    Ok(SigningPackage::new(commitments, message))
}

/// Round 2 (Custodian side): Computes a partial threshold signature share without exposing key share.
pub fn custodian_round2_sign(
    signing_package: &SigningPackage,
    nonces: &SigningNonces,
    key_package: &KeyPackage,
) -> Result<SignatureShare, BreakGlassError> {
    frost::round2::sign(signing_package, nonces, key_package)
        .map_err(|e| BreakGlassError::FrostError(format!("FROST round2 sign failed: {e}")))
}

/// Coordinator verifies every partial signature share against the group public key package
/// and aggregates them into a single 64-byte standard Ed25519 signature.
pub fn coordinator_aggregate(
    signing_package: &SigningPackage,
    signature_shares: &BTreeMap<Identifier, SignatureShare>,
    public_key_package: &PublicKeyPackage,
    threshold_t: usize,
) -> Result<Signature, BreakGlassError> {
    if signature_shares.len() < threshold_t {
        return Err(BreakGlassError::InsufficientQuorum {
            required: threshold_t,
            provided: signature_shares.len(),
        });
    }
    frost::aggregate(signing_package, signature_shares, public_key_package)
        .map_err(|e| BreakGlassError::FrostError(format!("FROST aggregate failed: {e}")))
}

/// Stateless verification executed by `ca-signer-service` before honoring any Break-Glass command.
pub fn verify_breakglass_signature(
    group_verifying_key_bytes: &[u8],
    canonical_payload: &[u8],
    signature_bytes: &[u8],
) -> Result<(), BreakGlassError> {
    let vk = VerifyingKey::deserialize(group_verifying_key_bytes)
        .map_err(|e| BreakGlassError::FrostError(format!("invalid group verifying key: {e}")))?;
    let sig = Signature::deserialize(signature_bytes)
        .map_err(|e| BreakGlassError::FrostError(format!("invalid FROST signature bytes: {e}")))?;
    vk.verify(canonical_payload, &sig)
        .map_err(|e| BreakGlassError::FrostError(format!("FROST signature verification failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frost_3_of_5_trustless_dkg_and_threshold_signing() {
        let dkg = run_trustless_dkg(3, 5).expect("3-of-5 DKG must succeed");
        let payload = b"BREAKGLASS:EMERGENCY_REVOKE_CA:intermediate-ca-2026";

        // Pick 3 of 5 custodians (custodians 1, 3, 5)
        let chosen: Vec<Identifier> = [1u16, 3, 5]
            .into_iter()
            .map(|i| Identifier::try_from(i).unwrap())
            .collect();

        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for &id in &chosen {
            let (n, c) = custodian_round1_commit(&dkg.key_packages[&id]);
            nonces.insert(id, n);
            commitments.insert(id, c);
        }

        let signing_pkg = coordinator_build_signing_package(commitments, payload, 3).unwrap();

        let mut shares = BTreeMap::new();
        for &id in &chosen {
            let share =
                custodian_round2_sign(&signing_pkg, &nonces[&id], &dkg.key_packages[&id]).unwrap();
            shares.insert(id, share);
        }

        let group_sig =
            coordinator_aggregate(&signing_pkg, &shares, &dkg.public_key_package, 3).unwrap();

        let vk_bytes = dkg
            .public_key_package
            .verifying_key()
            .serialize()
            .unwrap();
        let sig_bytes = group_sig.serialize().unwrap();

        verify_breakglass_signature(&vk_bytes, payload, &sig_bytes)
            .expect("valid 3-of-5 FROST signature must verify");
        assert!(verify_breakglass_signature(&vk_bytes, b"tampered-payload", &sig_bytes).is_err());
    }

    #[test]
    fn frost_below_threshold_quorum_rejected() {
        let dkg = run_trustless_dkg(3, 5).unwrap();
        let id1 = Identifier::try_from(1u16).unwrap();
        let id2 = Identifier::try_from(2u16).unwrap();
        let (_, c1) = custodian_round1_commit(&dkg.key_packages[&id1]);
        let (_, c2) = custodian_round1_commit(&dkg.key_packages[&id2]);

        let mut commitments = BTreeMap::new();
        commitments.insert(id1, c1);
        commitments.insert(id2, c2);

        assert!(coordinator_build_signing_package(commitments, b"payload", 3).is_err());
    }
}
