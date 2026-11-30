//! A signing key whose private half lives in stupid vault. apple-codesign hands every CMS
//! signature's signed attributes to `try_sign`; this posts them to the session's
//! `developer-id/sign` endpoint and returns the vault's RSA signature.

use bytes::Bytes;
use x509_certificate::{
    CapturedX509Certificate, KeyAlgorithm, KeyInfoSigner, Sign, Signature, SignatureAlgorithm,
    Signer, X509CertificateError,
};
use zeroize::Zeroizing;

use crate::vault::Session;

pub struct VaultSigner<'a> {
    session: &'a Session,
    certificate: CapturedX509Certificate,
    signatures: std::sync::atomic::AtomicUsize,
}

impl<'a> VaultSigner<'a> {
    pub fn new(session: &'a Session, certificate: CapturedX509Certificate) -> anyhow::Result<Self> {
        // The vault signs RSASSA-PKCS1-v1_5 with SHA-256, which is what Developer ID
        // certificates use. Anything else would produce a signature that does not verify.
        if certificate.key_algorithm() != Some(KeyAlgorithm::Rsa) {
            anyhow::bail!(
                "the session's certificate has a {:?} key; only RSA Developer ID certificates are supported",
                certificate.key_algorithm()
            );
        }
        Ok(Self {
            session,
            certificate,
            signatures: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub fn signatures(&self) -> usize {
        self.signatures.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Signer<Signature> for VaultSigner<'_> {
    fn try_sign(&self, message: &[u8]) -> Result<Signature, signature::Error> {
        if let Ok(path) = std::env::var("VAULT_CODESIGN_DUMP_SIGNED_ATTRIBUTES") {
            let n = self.signatures.load(std::sync::atomic::Ordering::SeqCst);
            std::fs::write(format!("{path}.{n}.der"), message)
                .map_err(signature::Error::from_source)?;
        }
        let signature = self
            .session
            .sign(message)
            .map_err(|e| signature::Error::from_source(format!("{e:#}")))?;
        self.signatures
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Signature::from(signature))
    }
}

impl Sign for VaultSigner<'_> {
    #[allow(deprecated)]
    fn sign(&self, message: &[u8]) -> Result<(Vec<u8>, SignatureAlgorithm), X509CertificateError> {
        let algorithm = self.signature_algorithm()?;
        let signature = self
            .try_sign(message)
            .map_err(|e| X509CertificateError::Other(format!("vault signing failed: {e}")))?;
        Ok((signature.into(), algorithm))
    }

    fn key_algorithm(&self) -> Option<KeyAlgorithm> {
        Some(KeyAlgorithm::Rsa)
    }

    fn public_key_data(&self) -> Bytes {
        self.certificate.public_key_data()
    }

    fn signature_algorithm(&self) -> Result<SignatureAlgorithm, X509CertificateError> {
        Ok(SignatureAlgorithm::RsaSha256)
    }

    fn private_key_data(&self) -> Option<Zeroizing<Vec<u8>>> {
        // The private key never leaves the vault.
        None
    }

    fn rsa_primes(
        &self,
    ) -> Result<Option<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)>, X509CertificateError> {
        Ok(None)
    }
}

impl KeyInfoSigner for VaultSigner<'_> {}
