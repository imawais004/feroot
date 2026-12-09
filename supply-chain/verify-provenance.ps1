<#
.SYNOPSIS
    Pre-Deployment Binary Provenance & SBOM Attestation Verifier (Windows PowerShell).
.DESCRIPTION
    Verifies Sigstore Cosign signatures, SLSA Level 3 build provenance attestations,
    and attached CycloneDX SBOM integrity before promoting a Fe Root binary or container.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Artifact,

    [string]$IdentityRegex = "https://github.com/imawais004/feroot/.github/workflows/supply-chain-ci.yml@refs/tags/v.*",

    [string]$OidcIssuer = "https://token.actions.githubusercontent.com"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) {
    throw "cosign CLI not found in PATH. Install Sigstore Cosign before running provenance verification."
}

Write-Host "[1/3] Verifying Sigstore Cosign signature & Rekor transparency log for $Artifact..."
cosign verify `
    --certificate-identity-regexp $IdentityRegex `
    --certificate-oidc-issuer $OidcIssuer `
    $Artifact
if ($LASTEXITCODE -ne 0) { throw "Cosign signature verification failed." }

Write-Host "[2/3] Verifying SLSA Level 3 build provenance attestation..."
cosign verify-attestation `
    --type slsaprovenance `
    --certificate-identity-regexp $IdentityRegex `
    --certificate-oidc-issuer $OidcIssuer `
    $Artifact | Out-Null
if ($LASTEXITCODE -ne 0) { throw "SLSA provenance attestation verification failed." }

Write-Host "[3/3] Verifying CycloneDX SBOM attestation..."
cosign verify-attestation `
    --type cyclonedx `
    --certificate-identity-regexp $IdentityRegex `
    --certificate-oidc-issuer $OidcIssuer `
    $Artifact | Out-Null
if ($LASTEXITCODE -ne 0) { throw "CycloneDX SBOM attestation verification failed." }

Write-Host "SUCCESS: Artifact provenance, SLSA attestation, and SBOM verified." -ForegroundColor Green
