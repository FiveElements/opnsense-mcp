//! Épinglage du certificat d'OPNsense par empreinte SHA-256 (`OPNSENSE_CERT_SHA256`).
//!
//! Pour un certificat auto-signé (le cas par défaut d'OPNsense), fournir un CA est malcommode et
//! `OPNSENSE_INSECURE` accepte n'importe quel certificat (un MITM sur le LAN récupère alors les identifiants Basic).
//! L'épinglage n'accepte que le certificat dont l'empreinte est connue : la chaîne et le nom ne sont pas vérifiés,
//! mais la signature de la poignée de main l'est (preuve de possession de la clé privée du certificat épinglé).
use std::sync::Arc;

use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};

use super::ApiError;

/// Lit une empreinte SHA-256 : 64 chiffres hexadécimaux, séparateurs « : », espaces et préfixe `sha256:` tolérés.
pub fn parse_fingerprint(raw: &str) -> Result<[u8; 32], ApiError> {
    let invalid = || {
        ApiError::Transport(
            "OPNSENSE_CERT_SHA256 invalide : empreinte SHA-256 attendue (64 chiffres hexadécimaux, ex. sortie de \
             openssl x509 -noout -fingerprint -sha256)"
                .into(),
        )
    };
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .or_else(|| trimmed.strip_prefix("sha256 Fingerprint="))
        .or_else(|| trimmed.strip_prefix("SHA256 Fingerprint="))
        .unwrap_or(trimmed);
    let hex: Vec<u8> = body.bytes().filter(|b| !matches!(b, b':' | b' ' | b'-')).collect();
    if hex.len() != 64 {
        return Err(invalid());
    }
    let mut out = [0u8; 32];
    for (i, pair) in hex.chunks(2).enumerate() {
        let s = std::str::from_utf8(pair).map_err(|_| invalid())?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

/// Vérificateur : accepte uniquement le certificat feuille d'empreinte `fingerprint`.
#[derive(Debug)]
pub struct PinnedVerifier {
    fingerprint: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedVerifier {
    pub fn new(fingerprint: [u8; 32], provider: &CryptoProvider) -> Self {
        Self { fingerprint, algorithms: provider.signature_verification_algorithms }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if actual == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            tracing::warn!(
                "certificat d'OPNsense refusé : son empreinte SHA-256 ne correspond pas à OPNSENSE_CERT_SHA256 \
                 (certificat renouvelé, ou interception)"
            );
            Err(rustls::Error::General("empreinte du certificat différente de OPNSENSE_CERT_SHA256".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Configuration rustls qui n'accepte que le certificat épinglé.
pub fn client_config(fingerprint: [u8; 32]) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedVerifier::new(fingerprint, &provider));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|_| unreachable!("versions TLS par défaut prises en charge par aws-lc-rs"))
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_accept_common_spellings() {
        let colon = "AB:".repeat(31) + "AB";
        for raw in ["ab".repeat(32), colon.clone(), format!("sha256:{colon}"), format!("SHA256 Fingerprint={colon}")] {
            assert_eq!(parse_fingerprint(&raw).ok(), Some([0xab; 32]), "{raw}");
        }
        for bad in ["", "ab", &"zz".repeat(32), &"ab".repeat(33)] {
            assert!(parse_fingerprint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_pinned_certificate_is_accepted() {
        let cert = CertificateDer::from(b"certificat de test".to_vec());
        let good: [u8; 32] = Sha256::digest(cert.as_ref()).into();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let name = ServerName::try_from("fw.lan").unwrap_or_else(|_| unreachable!());
        let check = |fp| PinnedVerifier::new(fp, &provider).verify_server_cert(&cert, &[], &name, &[], UnixTime::now());
        assert!(check(good).is_ok());
        let mut other = good;
        other[0] ^= 1;
        assert!(check(other).is_err());
        let _ = client_config(good);
    }
}
