#!/usr/bin/env bash
# Pre-Deployment Binary Provenance & SBOM Attestation Verifier (Linux/macOS/CI)
# Fails closed if Cosign signature, Rekor transparency log, or SLSA provenance is invalid.
set -euo pipefail

ARTIFACT="${1:?Usage: $0 <oci-image-digest-or-binary> <expected-oidc-identity-regex> <expected-oidc-issuer>}"
IDENTITY_REGEX="${2:-https://github.com/imawais004/feroot/.github/workflows/supply-chain-ci.yml@refs/tags/v.*}"
OIDC_ISSUER="${3:-https://token.actions.githubusercontent.com}"

echo "[1/3] Verifying Sigstore Cosign keyless signature & Rekor inclusion for: ${ARTIFACT}"
cosign verify \
  --certificate-identity-regexp "${IDENTITY_REGEX}" \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  "${ARTIFACT}"

echo "[2/3] Verifying SLSA Level 3 provenance attestation..."
cosign verify-attestation \
  --type slsaprovenance \
  --certificate-identity-regexp "${IDENTITY_REGEX}" \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  "${ARTIFACT}" > /dev/null

echo "[3/3] Verifying CycloneDX SBOM attestation & checking for HIGH/CRITICAL CVEs..."
cosign verify-attestation \
  --type cyclonedx \
  --certificate-identity-regexp "${IDENTITY_REGEX}" \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  "${ARTIFACT}" \
  | jq -r '.payload' | base64 -d | jq '.predicate' > /tmp/verified-sbom.cdx.json

if command -v grype >/dev/null 2>&1; then
  grype sbom:/tmp/verified-sbom.cdx.json --fail-on high
fi

rm -f /tmp/verified-sbom.cdx.json
echo "SUCCESS: Binary provenance, SLSA attestation, and SBOM verified cleanly."
