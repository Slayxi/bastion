use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Args;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

#[derive(Args)]
pub struct TlsArgs {
    /// Host to check, optionally with :port (default 443)
    host: String,

    /// Warn when the certificate expires within this many days
    #[arg(long, default_value_t = 30)]
    warn_days: i64,

    /// Connection timeout in seconds
    #[arg(long, default_value_t = 10)]
    timeout: u64,
}

#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    error: Mutex<Option<String>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(e) = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            *self.error.lock().unwrap() = Some(e.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct Report {
    protocol: String,
    cipher: String,
    chain: Vec<CertificateDer<'static>>,
    validation_error: Option<String>,
}

fn handshake(host: &str, port: u16, timeout: Duration) -> io::Result<Report> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(io::Error::other)?;
    let verifier = Arc::new(RecordingVerifier { inner, error: Mutex::new(None) });

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();

    let name = ServerName::try_from(host.to_string()).map_err(io::Error::other)?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;

    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host did not resolve"))?;
    let mut sock = TcpStream::connect_timeout(&addr, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;

    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();

    let validation_error = verifier.error.lock().unwrap().take();
    Ok(Report {
        protocol: conn.protocol_version().map(|v| format!("{v:?}")).unwrap_or_default(),
        cipher: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_default(),
        chain: conn
            .peer_certificates()
            .map(|c| c.iter().map(|d| d.clone().into_owned()).collect())
            .unwrap_or_default(),
        validation_error,
    })
}

fn signature_name(oid: &str) -> &str {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.3.101.112" => "Ed25519",
        other => other,
    }
}

pub fn run(args: TlsArgs) -> i32 {
    let (host, port) = match args.host.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().unwrap()),
        _ => (args.host.clone(), 443),
    };

    let report = match handshake(&host, port, Duration::from_secs(args.timeout)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("TLS handshake with {host}:{port} failed: {e}");
            return 2;
        }
    };

    let Some(leaf) = report.chain.first() else {
        eprintln!("server sent no certificate");
        return 2;
    };
    let Ok((_, cert)) = X509Certificate::from_der(leaf) else {
        eprintln!("could not parse the server certificate");
        return 2;
    };

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let not_after = cert.validity().not_after.timestamp();
    let days_left = (not_after - now).div_euclid(86_400);

    let sans: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    GeneralName::DNSName(d) => Some(d.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let key = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(k)) => (format!("RSA {} bits", k.key_size()), k.key_size() < 2048),
        Ok(PublicKey::EC(k)) => (format!("EC {} bits", k.key_size()), k.key_size() < 256),
        Ok(_) => ("other".to_string(), false),
        Err(_) => ("unknown".to_string(), false),
    };
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature = signature_name(&sig_oid);

    println!("{host}:{port}");
    println!("  Protocol     {}", report.protocol);
    println!("  Cipher       {}", report.cipher);
    println!("  Subject      {}", cert.subject());
    println!("  Issuer       {}", cert.issuer());
    println!("  Names        {}", sans.join(", "));
    println!("  Valid until  {} ({days_left} days)", cert.validity().not_after);
    println!("  Key          {}", key.0);
    println!("  Signature    {signature}");
    println!("  Chain        {} certificates\n", report.chain.len());

    let mut problems: Vec<(bool, String)> = Vec::new();
    if let Some(e) = &report.validation_error {
        problems.push((true, format!("Certificate does not validate: {e}")));
    }
    if days_left < 0 {
        problems.push((true, "Certificate has expired".into()));
    } else if days_left < args.warn_days {
        problems.push((days_left < 7, format!("Certificate expires in {days_left} days")));
    }
    if cert.subject() == cert.issuer() {
        problems.push((true, "Certificate is self-signed".into()));
    }
    if key.1 {
        problems.push((true, format!("Weak key: {}", key.0)));
    }
    if signature.starts_with("sha1") {
        problems.push((true, "Certificate is signed with SHA-1".into()));
    }
    if report.protocol != "TLSv1_3" {
        problems.push((false, format!("Server negotiated {} instead of TLS 1.3", report.protocol)));
    }

    if problems.is_empty() {
        println!("  OK");
    }
    for (critical, msg) in &problems {
        println!("  [{}] {msg}", if *critical { "FAIL" } else { "WARN" });
    }
    i32::from(problems.iter().any(|p| p.0))
}
