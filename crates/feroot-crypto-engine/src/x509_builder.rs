#![forbid(unsafe_code)]

//! High-level X.509v3 Certificate Builder supporting Pure Classical ECC,
//! Pure NIST PQC (ML-DSA / SLH-DSA), RFC 10073 Composite ML-DSA, and X.509v3 Catalyst profiles.

use crate::catalyst::CatalystExtensions;
use crate::composite::{sign_composite, CompositePublicKey, CompositeSuite};
use crate::error::CryptoError;
use crate::profiles::{generate_serial_number, CertificateProfile, KeyUsagePolicy};
use chrono::{DateTime, Duration, Utc};
use der::{asn1::BitString, Encode, EncodePem};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::{
    certificate::{Certificate, TbsCertificate, Version},
    ext::{
        pkix::{BasicConstraints, KeyUsage, KeyUsages},
        Extension,
    },
    name::Name,
    serial_number::SerialNumber,
    time::{Time, Validity},
};
use const_oid::db::rfc5280::{ID_CE_BASIC_CONSTRAINTS, ID_CE_KEY_USAGE};
use der::asn1::OctetString;

fn build_standard_extensions(
    is_ca: bool,
    policy: &KeyUsagePolicy,
) -> Result<Vec<Extension>, CryptoError> {
    let bc = BasicConstraints {
        ca: is_ca,
        path_len_constraint: if is_ca { Some(0) } else { None },
    };
    let bc_ext = Extension {
        extn_id: ID_CE_BASIC_CONSTRAINTS,
        critical: true,
        extn_value: OctetString::new(
            bc.to_der()
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        )
        .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
    };

    let mut bits = x509_cert::der::flagset::FlagSet::<KeyUsages>::default();
    if policy.digital_signature {
        bits |= KeyUsages::DigitalSignature;
    }
    if policy.non_repudiation {
        bits |= KeyUsages::NonRepudiation;
    }
    if policy.key_cert_sign {
        bits |= KeyUsages::KeyCertSign;
    }
    if policy.crl_sign {
        bits |= KeyUsages::CRLSign;
    }
    let ku = KeyUsage(bits);
    let ku_ext = Extension {
        extn_id: ID_CE_KEY_USAGE,
        critical: true,
        extn_value: OctetString::new(
            ku.to_der()
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        )
        .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
    };

    Ok(vec![bc_ext, ku_ext])
}

/// Parameters for issuing an X.509v3 certificate.
#[derive(Debug, Clone)]
pub struct IssuanceParams {
    pub subject_dn: String,
    pub issuer_dn: String,
    pub profile: CertificateProfile,
    pub validity_days: u32,
    pub is_ca: bool,
    pub key_usage: KeyUsagePolicy,
    /// Primary SubjectPublicKeyInfo DER (or classical SPKI in hybrid profiles).
    pub primary_spki_der: Vec<u8>,
    /// Optional secondary PQC SPKI DER (required for RFC 10073 Composite & X.509v3 Catalyst).
    pub alt_pqc_spki_der: Option<Vec<u8>>,
}

/// Issued X.509 certificate artifact with canonical DER, PEM, and metadata.
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    pub serial_hex: String,
    pub der: Vec<u8>,
    pub pem: String,
    pub profile: CertificateProfile,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    /// Pre-Alt TBS bytes (populated for Catalyst certificates to aid dual verification).
    pub catalyst_pre_alt_tbs: Option<Vec<u8>>,
}

/// Builds and signs an X.509v3 certificate using pluggable classical & PQC signing closures
/// (allowing transparent routing to PKCS #11 HSM handles or OpenSSL 3.5 software keys).
pub fn issue_certificate<Fp, Fc>(
    params: &IssuanceParams,
    sign_primary_or_pqc: Fp,
    sign_classical: Option<Fc>,
) -> Result<IssuedCertificate, CryptoError>
where
    Fp: FnOnce(&[u8]) -> Result<Vec<u8>, CryptoError>,
    Fc: FnOnce(&[u8]) -> Result<Vec<u8>, CryptoError>,
{
    let max_days = params.profile.max_validity_days(params.is_ca);
    if params.validity_days == 0 || params.validity_days > max_days {
        return Err(CryptoError::PolicyViolation(format!(
            "validity_days {} exceeds policy range 1..={max_days} for profile {:?}",
            params.validity_days, params.profile
        )));
    }
    params
        .key_usage
        .validate_for_profile(params.profile, params.is_ca)?;

    let serial_bytes = generate_serial_number();
    let serial_hex = hex::encode(serial_bytes);
    let serial_number = SerialNumber::new(&serial_bytes)
        .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

    let issuer: Name = params
        .issuer_dn
        .parse()
        .map_err(|e| CryptoError::Asn1Error(format!("invalid issuer DN: {e}")))?;
    let subject: Name = params
        .subject_dn
        .parse()
        .map_err(|e| CryptoError::Asn1Error(format!("invalid subject DN: {e}")))?;

    let not_before = Utc::now();
    let not_after = not_before + Duration::days(i64::from(params.validity_days));
    let validity = Validity {
        not_before: Time::try_from(std::time::SystemTime::from(not_before))
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        not_after: Time::try_from(std::time::SystemTime::from(not_after))
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
    };

    let sig_alg = AlgorithmIdentifierOwned {
        oid: params.profile.oid(),
        parameters: None,
    };
    let base_extensions = build_standard_extensions(params.is_ca, &params.key_usage)?;

    if params.profile.is_composite() {
        let suite = CompositeSuite::from_profile(params.profile)?;
        let alt_pqc_spki = params.alt_pqc_spki_der.as_deref().ok_or_else(|| {
            CryptoError::PolicyViolation(
                "RFC 10073 composite profile requires both PQC and classical public keys".into(),
            )
        })?;
        let classical_signer = sign_classical.ok_or_else(|| {
            CryptoError::PolicyViolation(
                "RFC 10073 composite profile requires a classical CA signing handle".into(),
            )
        })?;

        let comp_pk = CompositePublicKey::new(alt_pqc_spki, &params.primary_spki_der)?;
        let comp_pk_der = comp_pk.to_der_bytes()?;
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: sig_alg.clone(),
            subject_public_key: BitString::from_bytes(&comp_pk_der)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        };

        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number,
            signature: sig_alg.clone(),
            issuer,
            validity,
            subject,
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(base_extensions),
        };
        let tbs_der = tbs
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        let comp_sig = sign_composite(suite, &tbs_der, b"", sign_primary_or_pqc, classical_signer)?;
        let comp_sig_der = comp_sig.to_der_bytes()?;

        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(&comp_sig_der)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        };
        let der_bytes = cert
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;
        let pem = cert
            .to_pem(der::pem::LineEnding::LF)
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        return Ok(IssuedCertificate {
            serial_hex,
            der: der_bytes,
            pem,
            profile: params.profile,
            not_before,
            not_after,
            catalyst_pre_alt_tbs: None,
        });
    }

    if params.profile.is_catalyst() {
        let alt_pqc_spki = params.alt_pqc_spki_der.as_deref().ok_or_else(|| {
            CryptoError::PolicyViolation(
                "X.509v3 Catalyst profile requires alt_pqc_spki_der for SubjectAltPublicKeyInfo"
                    .into(),
            )
        })?;
        let classical_signer = sign_classical.ok_or_else(|| {
            CryptoError::PolicyViolation(
                "X.509v3 Catalyst profile requires a primary classical CA signing handle".into(),
            )
        })?;
        let alt_alg = match params.profile {
            CertificateProfile::CatalystP384MlDsa65 => crate::profiles::AlgorithmSpec::MlDsa65,
            CertificateProfile::CatalystP384SlhDsa256s => {
                crate::profiles::AlgorithmSpec::SlhDsaSha2_256s
            }
            _ => unreachable!(),
        };

        let spki: SubjectPublicKeyInfoOwned = der::Decode::from_der(&params.primary_spki_der)
            .map_err(|e| CryptoError::Asn1Error(format!("invalid primary SPKI DER: {e}")))?;

        let (ext_alt_pk, ext_alt_alg) =
            CatalystExtensions::pre_sign_extensions(alt_pqc_spki, alt_alg)?;
        let mut pre_extensions = base_extensions.clone();
        pre_extensions.push(ext_alt_pk.clone());
        pre_extensions.push(ext_alt_alg.clone());

        let pre_tbs = TbsCertificate {
            version: Version::V3,
            serial_number: serial_number.clone(),
            signature: sig_alg.clone(),
            issuer: issuer.clone(),
            validity: validity.clone(),
            subject: subject.clone(),
            subject_public_key_info: spki.clone(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(pre_extensions),
        };
        let pre_alt_tbs_der = pre_tbs
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        // Step 1: Sign canonical Pre-Alt TBS with PQC CA key -> embed AltSignatureValue (2.5.29.74)
        let alt_sig_bytes = sign_primary_or_pqc(&pre_alt_tbs_der)?;
        let ext_alt_sig = CatalystExtensions::build_alt_sig_extension(&alt_sig_bytes)?;

        let mut final_extensions = base_extensions;
        final_extensions.push(ext_alt_pk);
        final_extensions.push(ext_alt_alg);
        final_extensions.push(ext_alt_sig);

        let final_tbs = TbsCertificate {
            version: Version::V3,
            serial_number,
            signature: sig_alg.clone(),
            issuer,
            validity,
            subject,
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(final_extensions),
        };
        let final_tbs_der = final_tbs
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        // Step 2: Sign final TBS (including AltSignatureValue) with classical ECDSA P-384 CA key
        let primary_sig = classical_signer(&final_tbs_der)?;

        let cert = Certificate {
            tbs_certificate: final_tbs,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(&primary_sig)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        };
        let der_bytes = cert
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;
        let pem = cert
            .to_pem(der::pem::LineEnding::LF)
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        return Ok(IssuedCertificate {
            serial_hex,
            der: der_bytes,
            pem,
            profile: params.profile,
            not_before,
            not_after,
            catalyst_pre_alt_tbs: Some(pre_alt_tbs_der),
        });
    }

    // Pure classical ECC or pure NIST PQC (ML-DSA / SLH-DSA)
    let spki: SubjectPublicKeyInfoOwned = der::Decode::from_der(&params.primary_spki_der)
        .map_err(|e| CryptoError::Asn1Error(format!("invalid subject SPKI DER: {e}")))?;

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number,
        signature: sig_alg.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(base_extensions),
    };
    let tbs_der = tbs
        .to_der()
        .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;
    let sig_bytes = sign_primary_or_pqc(&tbs_der)?;

    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&sig_bytes)
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
    };
    let der_bytes = cert
        .to_der()
        .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;
    let pem = cert
        .to_pem(der::pem::LineEnding::LF)
        .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

    Ok(IssuedCertificate {
        serial_hex,
        der: der_bytes,
        pem,
        profile: params.profile,
        not_before,
        not_after,
        catalyst_pre_alt_tbs: None,
    })
}
