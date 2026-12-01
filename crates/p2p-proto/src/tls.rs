use crate::crypto::CertFingerprint;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig as TlsClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    PeerIncompatible, ServerConfig as TlsServerConfig, SignatureScheme,
};
use std::path::Path;
use std::sync::Arc;

pub struct SelfSignedIdentity {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivatePkcs8KeyDer<'static>,
    pub fingerprint: CertFingerprint,
}

impl Clone for SelfSignedIdentity {
    fn clone(&self) -> Self {
        Self {
            cert_der: self.cert_der.clone(),
            key_der: self.key_der.clone_key(),
            fingerprint: self.fingerprint,
        }
    }
}

impl SelfSignedIdentity {
    /// Generates an ephemeral Ed25519 self-signed certificate and computes its SHA-256 fingerprint.
    pub fn generate(common_name: &str) -> Result<Self, rcgen::Error> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519)?;
        let mut params = CertificateParams::new(vec![common_name.to_string(), "localhost".into()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let cert = params.self_signed(&key_pair)?;
        let cert_der = cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        let fingerprint = CertFingerprint::from_der(cert_der.as_ref());
        Ok(Self {
            cert_der,
            key_der,
            fingerprint,
        })
    }

    /// Loads a persisted DER cert/key pair from disk, or generates and saves a new Ed25519 identity.
    /// Ensures `p2p-server` keeps a stable TLS fingerprint across systemd/container restarts.
    pub fn load_or_generate(
        cert_path: &Path,
        key_path: &Path,
        common_name: &str,
    ) -> std::io::Result<Self> {
        if cert_path.exists() && key_path.exists() {
            let cert_bytes = std::fs::read(cert_path)?;
            let key_bytes = std::fs::read(key_path)?;
            let fingerprint = CertFingerprint::from_der(&cert_bytes);
            return Ok(Self {
                cert_der: CertificateDer::from(cert_bytes),
                key_der: PrivatePkcs8KeyDer::from(key_bytes),
                fingerprint,
            });
        }

        let id = Self::generate(common_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        if let Some(parent) = cert_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = key_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(cert_path, id.cert_der.as_ref())?;
        std::fs::write(key_path, id.key_der.secret_pkcs8_der())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(id)
    }

    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key_der.clone_key())
    }
}

pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(default_provider())
}

/// Builds a strict **TLS 1.3-only** server configuration (no TLS 1.2 fallback).
pub fn build_tls13_server_config(
    identity: &SelfSignedIdentity,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<TlsServerConfig, TlsError> {
    let builder = TlsServerConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut cfg = match client_verifier {
        Some(v) => builder
            .with_client_cert_verifier(v)
            .with_single_cert(vec![identity.cert_der.clone()], identity.private_key())?,
        None => builder
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert_der.clone()], identity.private_key())?,
    };
    cfg.alpn_protocols = alpn_protocols;
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

/// Builds a strict **TLS 1.3-only** client configuration (no TLS 1.2 fallback),
/// with optional mutual TLS (mTLS) client certificate authentication.
pub fn build_tls13_client_config(
    verifier: Arc<dyn ServerCertVerifier>,
    client_identity: Option<&SelfSignedIdentity>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<TlsClientConfig, TlsError> {
    let builder = TlsClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match client_identity {
        Some(id) => builder.with_client_auth_cert(vec![id.cert_der.clone()], id.private_key())?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

/// Verifies a TLS 1.3 server certificate strictly by SHA-256 fingerprint pinning.
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    expected: Option<CertFingerprint>,
    provider: Arc<CryptoProvider>,
}

impl PinnedServerCertVerifier {
    pub fn pinned(expected: CertFingerprint) -> Arc<Self> {
        Arc::new(Self {
            expected: Some(expected),
            provider: ring_crypto_provider(),
        })
    }

    /// Trust-on-first-use / development mode when server fingerprint is not pre-configured.
    pub fn allow_any_self_signed() -> Arc<Self> {
        Arc::new(Self {
            expected: None,
            provider: ring_crypto_provider(),
        })
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Some(expected) = self.expected {
            let actual = CertFingerprint::from_der(end_entity.as_ref());
            if actual != expected {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                        std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("cert fingerprint mismatch: got {actual}, expected {expected}"),
                        ),
                    ))),
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Pinned client certificate verifier for strict TLS 1.3 mutual authentication (mTLS) between P2P peers.
#[derive(Debug)]
pub struct PinnedClientCertVerifier {
    allowed: Arc<parking_lot::RwLock<std::collections::HashSet<CertFingerprint>>>,
    provider: Arc<CryptoProvider>,
}

impl PinnedClientCertVerifier {
    pub fn new(
        allowed: Arc<parking_lot::RwLock<std::collections::HashSet<CertFingerprint>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            allowed,
            provider: ring_crypto_provider(),
        })
    }
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let actual = CertFingerprint::from_der(end_entity.as_ref());
        if !self.allowed.read().contains(&actual) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("unauthorized peer client cert fingerprint: {actual}"),
                    ),
                ))),
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
