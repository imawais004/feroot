//! Strictly audited C FFI boundary to OpenSSL 3.5 LTS (`libcrypto` & `libssl`).
//!
//! All raw OpenSSL pointers are encapsulated in RAII structs implementing `Drop`,
//! ensuring deterministic cleanup and memory zeroization (`OPENSSL_cleanse`).
//! Every other module and crate in the workspace enforces `#![forbid(unsafe_code)]`.

#![allow(unsafe_code, non_camel_case_types)]

use crate::error::CryptoError;
use crate::profiles::AlgorithmSpec;
use libc::{c_char, c_int, c_long, c_uchar, c_ulong, c_void, size_t};
use std::ffi::{CStr, CString};
use std::ptr::{self, NonNull};
use zeroize::Zeroize;

// Opaque OpenSSL 3.5 types
#[repr(C)]
pub struct OSSL_LIB_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct OSSL_PROVIDER {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_PKEY {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_MD_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_PKEY_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct OSSL_PARAM {
    _private: [u8; 0],
}
#[repr(C)]
pub struct OSSL_STORE_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct OSSL_STORE_INFO {
    _private: [u8; 0],
}
#[repr(C)]
pub struct SSL_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct SSL_METHOD {
    _private: [u8; 0],
}

pub const OSSL_STORE_INFO_PKEY: c_int = 4;
pub const TLS1_3_VERSION: c_long = 0x0304;
pub const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
pub const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
pub const SSL_VERIFY_PEER: c_int = 0x01;
pub const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;

#[cfg(feature = "openssl35-ffi")]
extern "C" {
    fn OpenSSL_version_num() -> c_ulong;
    fn OpenSSL_version(t: c_int) -> *const c_char;

    fn CRYPTO_secure_malloc_init(sz: size_t, minsize: c_int) -> c_int;
    fn OPENSSL_cleanse(ptr: *mut c_void, len: size_t);

    fn ERR_get_error() -> c_ulong;
    fn ERR_error_string_n(e: c_ulong, buf: *mut c_char, len: size_t);

    fn OSSL_LIB_CTX_new() -> *mut OSSL_LIB_CTX;
    fn OSSL_LIB_CTX_free(ctx: *mut OSSL_LIB_CTX);
    fn OSSL_PROVIDER_load(ctx: *mut OSSL_LIB_CTX, name: *const c_char) -> *mut OSSL_PROVIDER;
    fn OSSL_PROVIDER_unload(prov: *mut OSSL_PROVIDER) -> c_int;

    fn EVP_PKEY_Q_keygen(
        libctx: *mut OSSL_LIB_CTX,
        propq: *const c_char,
        type_name: *const c_char,
        ...
    ) -> *mut EVP_PKEY;
    fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    fn i2d_PUBKEY(pkey: *const EVP_PKEY, pp: *mut *mut c_uchar) -> c_int;
    fn d2i_PUBKEY_ex(
        a: *mut *mut EVP_PKEY,
        pp: *mut *const c_uchar,
        length: c_long,
        libctx: *mut OSSL_LIB_CTX,
        propq: *const c_char,
    ) -> *mut EVP_PKEY;

    fn EVP_MD_CTX_new() -> *mut EVP_MD_CTX;
    fn EVP_MD_CTX_free(ctx: *mut EVP_MD_CTX);
    fn EVP_DigestSignInit_ex(
        ctx: *mut EVP_MD_CTX,
        pctx: *mut *mut EVP_PKEY_CTX,
        mdname: *const c_char,
        libctx: *mut OSSL_LIB_CTX,
        props: *const c_char,
        pkey: *mut EVP_PKEY,
        params: *const OSSL_PARAM,
    ) -> c_int;
    fn EVP_DigestSign(
        ctx: *mut EVP_MD_CTX,
        sigret: *mut c_uchar,
        siglen: *mut size_t,
        tbs: *const c_uchar,
        tbslen: size_t,
    ) -> c_int;
    fn EVP_DigestVerifyInit_ex(
        ctx: *mut EVP_MD_CTX,
        pctx: *mut *mut EVP_PKEY_CTX,
        mdname: *const c_char,
        libctx: *mut OSSL_LIB_CTX,
        props: *const c_char,
        pkey: *mut EVP_PKEY,
        params: *const OSSL_PARAM,
    ) -> c_int;
    fn EVP_DigestVerify(
        ctx: *mut EVP_MD_CTX,
        sigret: *const c_uchar,
        siglen: size_t,
        tbs: *const c_uchar,
        tbslen: size_t,
    ) -> c_int;

    fn OSSL_STORE_open_ex(
        uri: *const c_char,
        libctx: *mut OSSL_LIB_CTX,
        propq: *const c_char,
        ui_method: *const c_void,
        ui_data: *mut c_void,
        params: *const OSSL_PARAM,
        post_process: *const c_void,
        post_process_data: *mut c_void,
    ) -> *mut OSSL_STORE_CTX;
    fn OSSL_STORE_eof(ctx: *mut OSSL_STORE_CTX) -> c_int;
    fn OSSL_STORE_load(ctx: *mut OSSL_STORE_CTX) -> *mut OSSL_STORE_INFO;
    fn OSSL_STORE_INFO_get_type(info: *const OSSL_STORE_INFO) -> c_int;
    fn OSSL_STORE_INFO_get1_PKEY(info: *const OSSL_STORE_INFO) -> *mut EVP_PKEY;
    fn OSSL_STORE_INFO_free(info: *mut OSSL_STORE_INFO);
    fn OSSL_STORE_close(ctx: *mut OSSL_STORE_CTX) -> c_int;

    fn TLS_server_method() -> *const SSL_METHOD;
    fn TLS_client_method() -> *const SSL_METHOD;
    fn SSL_CTX_new_ex(
        libctx: *mut OSSL_LIB_CTX,
        propq: *const c_char,
        meth: *const SSL_METHOD,
    ) -> *mut SSL_CTX;
    fn SSL_CTX_free(ctx: *mut SSL_CTX);
    fn SSL_CTX_ctrl(ctx: *mut SSL_CTX, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn SSL_CTX_set_ciphersuites(ctx: *mut SSL_CTX, str_: *const c_char) -> c_int;
    fn SSL_CTX_set1_groups_list(ctx: *mut SSL_CTX, list: *const c_char) -> c_int;
    fn SSL_CTX_set_verify(ctx: *mut SSL_CTX, mode: c_int, cb: *const c_void);
}

#[cfg(feature = "openssl35-ffi")]
fn drain_openssl_errors() -> String {
    let mut msgs = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        // SAFETY: ERR_get_error pops from thread-local OpenSSL error queue.
        let code = unsafe { ERR_get_error() };
        if code == 0 {
            break;
        }
        // SAFETY: buf is valid writable memory of length 256.
        unsafe { ERR_error_string_n(code, buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
        if let Ok(cstr) = CStr::from_bytes_until_nul(&buf) {
            msgs.push(cstr.to_string_lossy().into_owned());
        }
    }
    if msgs.is_empty() {
        "unknown OpenSSL error".to_string()
    } else {
        msgs.join(" | ")
    }
}

/// RAII handle to an OpenSSL 3.5 `EVP_PKEY` (hardware-backed via PKCS #11 or software-generated).
pub struct EvpPkey {
    #[cfg(feature = "openssl35-ffi")]
    raw: NonNull<EVP_PKEY>,
    alg: AlgorithmSpec,
}

// SAFETY: OpenSSL 3.5 EVP_PKEY is reference-counted and thread-safe for concurrent signing/verification.
unsafe impl Send for EvpPkey {}
unsafe impl Sync for EvpPkey {}

impl std::fmt::Debug for EvpPkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvpPkey")
            .field("alg", &self.alg)
            .field("material", &"<REDACTED>")
            .finish()
    }
}

#[cfg(feature = "openssl35-ffi")]
impl Drop for EvpPkey {
    fn drop(&mut self) {
        // SAFETY: `raw` is uniquely owned by this RAII handle and released once.
        unsafe { EVP_PKEY_free(self.raw.as_ptr()) };
    }
}

impl EvpPkey {
    pub const fn algorithm(&self) -> AlgorithmSpec {
        self.alg
    }

    /// Exports the DER-encoded SubjectPublicKeyInfo (`SPKI`) bytes.
    #[cfg(feature = "openssl35-ffi")]
    pub fn public_key_spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        // SAFETY: Passing NULL pp queries required DER byte length.
        let len = unsafe { i2d_PUBKEY(self.raw.as_ptr(), ptr::null_mut()) };
        if len <= 0 {
            return Err(CryptoError::OpenSsl(drain_openssl_errors()));
        }
        let mut out = vec![0u8; len as usize];
        let mut out_ptr = out.as_mut_ptr();
        // SAFETY: `out` has exact capacity `len` allocated above.
        let written = unsafe { i2d_PUBKEY(self.raw.as_ptr(), &mut out_ptr) };
        if written <= 0 {
            return Err(CryptoError::OpenSsl(drain_openssl_errors()));
        }
        out.truncate(written as usize);
        Ok(out)
    }
}

/// RAII wrapper for an isolated OpenSSL 3.5 `OSSL_LIB_CTX` + active providers (`default`, `pkcs11`).
pub struct OsslEngine {
    #[cfg(feature = "openssl35-ffi")]
    libctx: NonNull<OSSL_LIB_CTX>,
    #[cfg(feature = "openssl35-ffi")]
    default_provider: NonNull<OSSL_PROVIDER>,
    #[cfg(feature = "openssl35-ffi")]
    pkcs11_provider: Option<NonNull<OSSL_PROVIDER>>,
}

// SAFETY: OSSL_LIB_CTX is thread-safe in OpenSSL 3.x once initialized.
unsafe impl Send for OsslEngine {}
unsafe impl Sync for OsslEngine {}

impl std::fmt::Debug for OsslEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslEngine")
            .field("version", &Self::runtime_version())
            .finish()
    }
}

#[cfg(feature = "openssl35-ffi")]
impl Drop for OsslEngine {
    fn drop(&mut self) {
        // SAFETY: Unload providers before freeing the parent library context.
        unsafe {
            if let Some(p11) = self.pkcs11_provider {
                OSSL_PROVIDER_unload(p11.as_ptr());
            }
            OSSL_PROVIDER_unload(self.default_provider.as_ptr());
            OSSL_LIB_CTX_free(self.libctx.as_ptr());
        }
    }
}

impl OsslEngine {
    /// Returns the runtime OpenSSL library version string.
    pub fn runtime_version() -> String {
        #[cfg(feature = "openssl35-ffi")]
        {
            // SAFETY: OpenSSL_version(0) returns a static null-terminated C string.
            let ptr = unsafe { OpenSSL_version(0) };
            if ptr.is_null() {
                return "unknown".into();
            }
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned()
        }
        #[cfg(not(feature = "openssl35-ffi"))]
        {
            "openssl35-ffi disabled".into()
        }
    }

    /// Initializes an isolated OpenSSL 3.5 LTS context, verifies version >= 3.5.0,
    /// activates the secure heap (`CRYPTO_secure_malloc_init`), and optionally loads `pkcs11-provider`.
    #[cfg(feature = "openssl35-ffi")]
    pub fn new(enable_pkcs11_provider: bool) -> Result<Self, CryptoError> {
        // Verify OpenSSL >= 3.5.0 (0x30500000)
        // SAFETY: Stateless query.
        let ver = unsafe { OpenSSL_version_num() };
        if ver < 0x3050_0000 {
            return Err(CryptoError::OpenSsl(format!(
                "OpenSSL 3.5+ LTS required for native ML-DSA/SLH-DSA; found version 0x{ver:x}"
            )));
        }

        // Best-effort secure locked heap initialization (1 MiB arena, 32-byte min chunk).
        // SAFETY: Safe to call multiple times; OpenSSL ignores subsequent calls if initialized.
        unsafe {
            let _ = CRYPTO_secure_malloc_init(1024 * 1024, 32);
        }

        // SAFETY: Allocates isolated OpenSSL library context.
        let libctx = NonNull::new(unsafe { OSSL_LIB_CTX_new() })
            .ok_or_else(|| CryptoError::OpenSsl(drain_openssl_errors()))?;

        let default_name = CString::new("default").map_err(|e| CryptoError::OpenSsl(e.to_string()))?;
        // SAFETY: `libctx` is valid; loads default provider containing ML-DSA/SLH-DSA/ML-KEM.
        let default_provider =
            NonNull::new(unsafe { OSSL_PROVIDER_load(libctx.as_ptr(), default_name.as_ptr()) })
                .ok_or_else(|| {
                    unsafe { OSSL_LIB_CTX_free(libctx.as_ptr()) };
                    CryptoError::OpenSsl(drain_openssl_errors())
                })?;

        let pkcs11_provider = if enable_pkcs11_provider {
            let p11_name =
                CString::new("pkcs11").map_err(|e| CryptoError::OpenSsl(e.to_string()))?;
            // SAFETY: Loads pkcs11-provider module configured via openssl-feroot.cnf.
            NonNull::new(unsafe { OSSL_PROVIDER_load(libctx.as_ptr(), p11_name.as_ptr()) })
        } else {
            None
        };

        Ok(Self {
            libctx,
            default_provider,
            pkcs11_provider,
        })
    }

    /// Generates an asymmetric keypair natively via OpenSSL 3.5 `EVP_PKEY_Q_keygen`.
    #[cfg(feature = "openssl35-ffi")]
    pub fn keygen(&self, alg: AlgorithmSpec) -> Result<EvpPkey, CryptoError> {
        let alg_c = CString::new(alg.openssl_name())
            .map_err(|e| CryptoError::OpenSsl(e.to_string()))?;

        let raw_ptr = if let Some(curve) = alg.ec_curve_name() {
            let curve_c = CString::new(curve).map_err(|e| CryptoError::OpenSsl(e.to_string()))?;
            // SAFETY: OpenSSL 3.x `EVP_PKEY_Q_keygen(libctx, NULL, "EC", curve_name)`
            unsafe {
                EVP_PKEY_Q_keygen(
                    self.libctx.as_ptr(),
                    ptr::null(),
                    alg_c.as_ptr(),
                    curve_c.as_ptr(),
                )
            }
        } else {
            // SAFETY: Parameterless keygen for ED25519, ML-DSA-44/65/87, SLH-DSA-*
            unsafe { EVP_PKEY_Q_keygen(self.libctx.as_ptr(), ptr::null(), alg_c.as_ptr()) }
        };

        let raw =
            NonNull::new(raw_ptr).ok_or_else(|| CryptoError::OpenSsl(drain_openssl_errors()))?;
        Ok(EvpPkey { raw, alg })
    }

    /// Imports a DER-encoded SubjectPublicKeyInfo (`SPKI`) as a verification-only `EvpPkey`.
    #[cfg(feature = "openssl35-ffi")]
    pub fn import_public_key_spki(
        &self,
        spki_der: &[u8],
        alg: AlgorithmSpec,
    ) -> Result<EvpPkey, CryptoError> {
        let mut ptr_in = spki_der.as_ptr();
        // SAFETY: `spki_der` is valid for `spki_der.len()` bytes.
        let raw_ptr = unsafe {
            d2i_PUBKEY_ex(
                ptr::null_mut(),
                &mut ptr_in,
                spki_der.len() as c_long,
                self.libctx.as_ptr(),
                ptr::null(),
            )
        };
        let raw =
            NonNull::new(raw_ptr).ok_or_else(|| CryptoError::OpenSsl(drain_openssl_errors()))?;
        Ok(EvpPkey { raw, alg })
    }

    /// Loads a hardware-resident private key via OpenSSL 3.5 `OSSL_STORE` and `pkcs11:` URI.
    /// Private key material stays inside the HSM and never touches host RAM.
    #[cfg(feature = "openssl35-ffi")]
    pub fn load_pkcs11_key(&self, uri: &str, alg: AlgorithmSpec) -> Result<EvpPkey, CryptoError> {
        let uri_c = CString::new(uri).map_err(|e| CryptoError::Pkcs11LoadError {
            uri: uri.to_string(),
            reason: e.to_string(),
        })?;
        // SAFETY: Opens OSSL_STORE session using isolated libctx.
        let store = unsafe {
            OSSL_STORE_open_ex(
                uri_c.as_ptr(),
                self.libctx.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if store.is_null() {
            return Err(CryptoError::Pkcs11LoadError {
                uri: uri.to_string(),
                reason: drain_openssl_errors(),
            });
        }

        let mut found: Option<NonNull<EVP_PKEY>> = None;
        // SAFETY: Iterate store objects until a PKEY is found or EOF.
        unsafe {
            while OSSL_STORE_eof(store) == 0 {
                let info = OSSL_STORE_load(store);
                if info.is_null() {
                    break;
                }
                if OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY {
                    let pkey = OSSL_STORE_INFO_get1_PKEY(info);
                    OSSL_STORE_INFO_free(info);
                    if let Some(nn) = NonNull::new(pkey) {
                        found = Some(nn);
                        break;
                    }
                } else {
                    OSSL_STORE_INFO_free(info);
                }
            }
            OSSL_STORE_close(store);
        }

        let raw = found.ok_or_else(|| CryptoError::Pkcs11LoadError {
            uri: uri.to_string(),
            reason: "no private key object matched PKCS #11 URI".into(),
        })?;

        Ok(EvpPkey { raw, alg })
    }

    /// Signs `message` with `key` via OpenSSL 3.5 `EVP_DigestSign`.
    /// Properly passes `NULL` digest for pure ML-DSA, SLH-DSA, and Ed25519 per FIPS 204/205.
    #[cfg(feature = "openssl35-ffi")]
    pub fn sign(&self, key: &EvpPkey, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        // SAFETY: Allocate EVP_MD_CTX and ensure freed on all return paths.
        let md_ctx = NonNull::new(unsafe { EVP_MD_CTX_new() })
            .ok_or_else(|| CryptoError::OpenSsl(drain_openssl_errors()))?;

        let md_cstr = key
            .alg
            .digest_name()
            .map(CString::new)
            .transpose()
            .map_err(|e| CryptoError::OpenSsl(e.to_string()))?;
        let md_ptr = md_cstr.as_ref().map_or(ptr::null(), |s| s.as_ptr());

        let result = (|| {
            // SAFETY: Initializes signing operation with valid libctx and key.
            let rc = unsafe {
                EVP_DigestSignInit_ex(
                    md_ctx.as_ptr(),
                    ptr::null_mut(),
                    md_ptr,
                    self.libctx.as_ptr(),
                    ptr::null(),
                    key.raw.as_ptr(),
                    ptr::null(),
                )
            };
            if rc != 1 {
                return Err(CryptoError::OpenSsl(drain_openssl_errors()));
            }

            let mut sig_len: size_t = 0;
            // SAFETY: First call queries exact signature buffer size.
            let rc = unsafe {
                EVP_DigestSign(
                    md_ctx.as_ptr(),
                    ptr::null_mut(),
                    &mut sig_len,
                    message.as_ptr(),
                    message.len(),
                )
            };
            if rc != 1 || sig_len == 0 {
                return Err(CryptoError::OpenSsl(drain_openssl_errors()));
            }

            let mut sig = vec![0u8; sig_len];
            // SAFETY: `sig` has length `sig_len`.
            let rc = unsafe {
                EVP_DigestSign(
                    md_ctx.as_ptr(),
                    sig.as_mut_ptr(),
                    &mut sig_len,
                    message.as_ptr(),
                    message.len(),
                )
            };
            if rc != 1 {
                sig.zeroize();
                return Err(CryptoError::OpenSsl(drain_openssl_errors()));
            }
            sig.truncate(sig_len);
            Ok(sig)
        })();

        // SAFETY: Always free MD context.
        unsafe { EVP_MD_CTX_free(md_ctx.as_ptr()) };
        result
    }

    /// Verifies `signature` over `message` with `pubkey` via OpenSSL 3.5 `EVP_DigestVerify`.
    #[cfg(feature = "openssl35-ffi")]
    pub fn verify(
        &self,
        pubkey: &EvpPkey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let md_ctx = NonNull::new(unsafe { EVP_MD_CTX_new() })
            .ok_or_else(|| CryptoError::OpenSsl(drain_openssl_errors()))?;

        let md_cstr = pubkey
            .alg
            .digest_name()
            .map(CString::new)
            .transpose()
            .map_err(|e| CryptoError::OpenSsl(e.to_string()))?;
        let md_ptr = md_cstr.as_ref().map_or(ptr::null(), |s| s.as_ptr());

        let result = (|| {
            // SAFETY: Initializes verification context with valid libctx and key.
            let rc = unsafe {
                EVP_DigestVerifyInit_ex(
                    md_ctx.as_ptr(),
                    ptr::null_mut(),
                    md_ptr,
                    self.libctx.as_ptr(),
                    ptr::null(),
                    pubkey.raw.as_ptr(),
                    ptr::null(),
                )
            };
            if rc != 1 {
                return Err(CryptoError::OpenSsl(drain_openssl_errors()));
            }

            // SAFETY: Single-shot verify (required for ML-DSA, SLH-DSA, and Ed25519).
            let rc = unsafe {
                EVP_DigestVerify(
                    md_ctx.as_ptr(),
                    signature.as_ptr(),
                    signature.len(),
                    message.as_ptr(),
                    message.len(),
                )
            };
            if rc == 1 {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed(drain_openssl_errors()))
            }
        })();

        // SAFETY: Always free MD context.
        unsafe { EVP_MD_CTX_free(md_ctx.as_ptr()) };
        result
    }

    /// Builds a hardened TLS 1.3-only `SSL_CTX` configured with OpenSSL 3.5 hybrid PQ groups
    /// (`X25519MLKEM768:SecP384r1MLKEM1024`) and AEAD-only ciphersuites.
    #[cfg(feature = "openssl35-ffi")]
    pub fn build_tls13_context(
        &self,
        is_server: bool,
        ciphersuites: &str,
        pq_groups: &str,
        require_mtls: bool,
    ) -> Result<Tls13SslCtx, CryptoError> {
        // SAFETY: Selects TLS_server_method or TLS_client_method.
        let method = unsafe {
            if is_server {
                TLS_server_method()
            } else {
                TLS_client_method()
            }
        };
        let ctx = NonNull::new(unsafe { SSL_CTX_new_ex(self.libctx.as_ptr(), ptr::null(), method) })
            .ok_or_else(|| CryptoError::TlsConfigError(drain_openssl_errors()))?;

        let ciphers_c =
            CString::new(ciphersuites).map_err(|e| CryptoError::TlsConfigError(e.to_string()))?;
        let groups_c =
            CString::new(pq_groups).map_err(|e| CryptoError::TlsConfigError(e.to_string()))?;

        // SAFETY: Enforce TLS 1.3 minimum AND maximum protocol version, ciphersuites, and hybrid groups.
        unsafe {
            if SSL_CTX_ctrl(
                ctx.as_ptr(),
                SSL_CTRL_SET_MIN_PROTO_VERSION,
                TLS1_3_VERSION,
                ptr::null_mut(),
            ) != 1
                || SSL_CTX_ctrl(
                    ctx.as_ptr(),
                    SSL_CTRL_SET_MAX_PROTO_VERSION,
                    TLS1_3_VERSION,
                    ptr::null_mut(),
                ) != 1
                || SSL_CTX_set_ciphersuites(ctx.as_ptr(), ciphers_c.as_ptr()) != 1
                || SSL_CTX_set1_groups_list(ctx.as_ptr(), groups_c.as_ptr()) != 1
            {
                SSL_CTX_free(ctx.as_ptr());
                return Err(CryptoError::TlsConfigError(drain_openssl_errors()));
            }

            if require_mtls {
                SSL_CTX_set_verify(
                    ctx.as_ptr(),
                    SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                    ptr::null(),
                );
            }
        }

        Ok(Tls13SslCtx { raw: ctx })
    }

    /// Explicitly cleanses a byte slice using OpenSSL's compiler-barrier `OPENSSL_cleanse`.
    pub fn cleanse_bytes(buf: &mut [u8]) {
        #[cfg(feature = "openssl35-ffi")]
        {
            // SAFETY: Valid mutable slice.
            unsafe { OPENSSL_cleanse(buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        }
        buf.zeroize();
    }
}

/// RAII handle to a hardened TLS 1.3-only OpenSSL 3.5 `SSL_CTX`.
pub struct Tls13SslCtx {
    #[cfg(feature = "openssl35-ffi")]
    raw: NonNull<SSL_CTX>,
}

impl std::fmt::Debug for Tls13SslCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls13SslCtx")
            .field("min_proto", &"TLSv1.3")
            .field("max_proto", &"TLSv1.3")
            .finish()
    }
}

#[cfg(feature = "openssl35-ffi")]
impl Drop for Tls13SslCtx {
    fn drop(&mut self) {
        // SAFETY: Uniquely owned SSL_CTX.
        unsafe { SSL_CTX_free(self.raw.as_ptr()) };
    }
}
