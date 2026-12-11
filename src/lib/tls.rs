use std::fs::File;
use std::io::{self, BufReader};
use std::sync::Arc;
use std::time::SystemTime;

use ring::signature;
use rustls::client::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier, ServerName};
use rustls::internal::msgs::handshake::DigitallySignedStruct;
use rustls::internal::msgs::handshake::DistinguishedNames;
use rustls::SignatureScheme;
use rustls::server::{ClientCertVerified, ClientCertVerifier, ResolvesServerCertUsingSni};
use rustls::sign::{self, CertifiedKey};
use rustls::{Certificate, Error, PrivateKey};
use rustls_pemfile::{certs, pkcs8_private_keys};
use tokio_rustls::rustls;
use tokio_rustls::TlsAcceptor;

use crate::config;

pub fn tls_acceptor_conf(cfg: config::Config) -> io::Result<TlsAcceptor> {
    let resolver = load_keypair(cfg)?;
    let config = rustls::server::ServerConfig::builder()
        .with_safe_defaults()
        .with_client_cert_verifier(Arc::new(GeminiClientAuth))
        .with_cert_resolver(Arc::new(resolver));
    let acceptor = TlsAcceptor::from(Arc::new(config));

    Ok(acceptor)
}

pub fn load_certs(path: &str) -> io::Result<Vec<Certificate>> {
    certs(&mut BufReader::new(File::open(path)?))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid cert"))
        .map(|mut certs| certs.drain(..).map(Certificate).collect())
}

fn load_key(path: &str) -> io::Result<Vec<PrivateKey>> {
    pkcs8_private_keys(&mut std::io::BufReader::new(std::fs::File::open(path)?))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid key"))
        .map(|mut keys| keys.drain(..).map(PrivateKey).collect())
}

fn load_keypair(cfg: config::Config) -> io::Result<ResolvesServerCertUsingSni> {
    let mut resolver = rustls::server::ResolvesServerCertUsingSni::new();

    for server in cfg.server.iter() {
        let key = load_key(&server.key)?.remove(0);
        let certs = load_certs(&server.cert)?;
        let signing_key = sign::any_supported_type(&key).expect("error loading key");

        resolver
            .add(
                &server.hostname.clone(),
                CertifiedKey::new(certs, signing_key),
            )
            .expect("error loading key");
    }
    Ok(resolver)
}

struct GeminiClientAuth;

impl ClientCertVerifier for GeminiClientAuth {
    fn client_auth_root_subjects(&self) -> Option<DistinguishedNames> {
        Some(Vec::new())
    }

    fn verify_client_cert(
        &self,
        _end_entity: &Certificate,
        _intermidiates: &[Certificate],
        _now: SystemTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> Option<bool> {
        Some(false)
    }

    // SECURITY: these used to return success unconditionally, so a client never
    // had to prove it holds the private key for the certificate it presented.
    // Anyone could replay another user's (public) certificate and impersonate
    // them via TLS_CLIENT_HASH / REMOTE_USER in CGI and SCGI apps.
    //
    // We verify the CertificateVerify signature ourselves rather than using
    // rustls' defaults, because those go through webpki's strict certificate
    // parser, which rejects valid self-signed Gemini client certs (X.509 v1,
    // or v3 with no extensions). No CA chain, hostname or expiry is checked:
    // Gemini client certs are self-signed by design.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_client_signature(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_client_signature(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        tokio_rustls::rustls::client::WebPkiVerifier::verification_schemes()
    }
}

// Proof-of-possession check for a self-signed client certificate: the handshake
// signature must verify against the public key inside the certificate.
fn verify_client_signature(
    message: &[u8],
    cert: &Certificate,
    dss: &DigitallySignedStruct,
    tls13: bool,
) -> Result<HandshakeSignatureValid, Error> {
    let (_, x509) = x509_parser::parse_x509_certificate(&cert.0)
        .map_err(|_| Error::InvalidCertificateEncoding)?;
    let public_key = x509.public_key().subject_public_key.data;

    type Alg = &'static dyn signature::VerificationAlgorithm;
    // In TLS 1.2 an ECDSA scheme names only the hash, so the key may be on
    // either curve; in TLS 1.3 the scheme also fixes the curve. Trying an
    // algorithm whose curve doesn't match the key simply fails to verify.
    let algs: Vec<Alg> = match dss.scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 if tls13 => vec![&signature::ECDSA_P256_SHA256_ASN1],
        SignatureScheme::ECDSA_NISTP384_SHA384 if tls13 => vec![&signature::ECDSA_P384_SHA384_ASN1],
        SignatureScheme::ECDSA_NISTP256_SHA256 => vec![
            &signature::ECDSA_P256_SHA256_ASN1,
            &signature::ECDSA_P384_SHA256_ASN1,
        ],
        SignatureScheme::ECDSA_NISTP384_SHA384 => vec![
            &signature::ECDSA_P384_SHA384_ASN1,
            &signature::ECDSA_P256_SHA384_ASN1,
        ],
        SignatureScheme::ED25519 => vec![&signature::ED25519],
        SignatureScheme::RSA_PSS_SHA256 => vec![&signature::RSA_PSS_2048_8192_SHA256],
        SignatureScheme::RSA_PSS_SHA384 => vec![&signature::RSA_PSS_2048_8192_SHA384],
        SignatureScheme::RSA_PSS_SHA512 => vec![&signature::RSA_PSS_2048_8192_SHA512],
        // PKCS#1 v1.5 signatures are not allowed in TLS 1.3 handshakes.
        SignatureScheme::RSA_PKCS1_SHA256 if !tls13 => vec![&signature::RSA_PKCS1_2048_8192_SHA256],
        SignatureScheme::RSA_PKCS1_SHA384 if !tls13 => vec![&signature::RSA_PKCS1_2048_8192_SHA384],
        SignatureScheme::RSA_PKCS1_SHA512 if !tls13 => vec![&signature::RSA_PKCS1_2048_8192_SHA512],
        _ => return Err(Error::InvalidCertificateSignatureType),
    };

    #[allow(deprecated)]
    let sig = &dss.sig.0;
    for alg in algs.iter() {
        if signature::UnparsedPublicKey::new(*alg, public_key)
            .verify(message, sig)
            .is_ok()
        {
            return Ok(HandshakeSignatureValid::assertion());
        }
    }
    Err(Error::InvalidCertificateSignature)
}

pub struct GeminiServerAuth;

impl ServerCertVerifier for GeminiServerAuth {
    fn verify_server_cert(
        &self,
        _end_entity: &Certificate,
        _intermediates: &[Certificate],
        _server_name: &ServerName,
        _scts: &mut dyn Iterator<Item = &[u8]>,
        _ocsp_response: &[u8],
        _now: SystemTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
}
// This was pull out of the depths of git.
// Rustls won't let self signed certs be used with sni which gemini requires.
// At 1.4.2 in https://gemini.circumlunar.space/docs/spec-spec.txt
/*
pub struct CertResolver {
    map: HashMap<String, Box<CertifiedKey>>,
}

impl CertResolver {
    pub fn from_config(cfg: config::Config) -> errors::Result<Self> {
        let mut map = HashMap::new();

        for server in cfg.server.iter() {
            let key = load_key(&server.key)?;
            let certs = load_certs(&server.cert)?;
            let signing_key = RsaSigningKey::new(&key).unwrap();

            //let signing_key_boxed: Arc<Box<dyn SigningKey>> = Arc::new(Box::new(signing_key));
            let signing_key_boxed = Arc::new(signing_key);
            map.insert(
                server.hostname.clone(),
                Box::new(CertifiedKey::new(certs, signing_key_boxed)),
            );
        }

        Ok(CertResolver { map })
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(hostname) = client_hello.server_name() {
            if let Some(cert) = self.map.get(hostname.into()) {
                let cert_box = Arc::new(cert);
                return Some(&cert_box);
            }
        }

        None
    }
}
*/
