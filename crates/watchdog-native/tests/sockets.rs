//! The native runtime's TCP and TLS probes, each against a local listener.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{date_time_ymd, CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use watchdog_engine::{ConnectRequest, HttpClient};
use watchdog_native::http_client::ReqwestClient;
use watchdog_native::tls::{certificate_not_after, not_after, public_roots};

fn request(address: SocketAddr, allow_private: bool) -> ConnectRequest {
    ConnectRequest {
        host: address.ip().to_string(),
        port: address.port(),
        timeout: Duration::from_secs(5),
        allow_private,
    }
}

/// A certificate for `127.0.0.1` and `localhost`, valid between the two dates.
fn certificate(
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
    params.not_before = date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = date_time_ymd(not_after.0, not_after.1, not_after.2);
    let key = KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    (
        certificate.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// Serves TLS with `certificate` on a loopback port.
async fn serve_tls(
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> SocketAddr {
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    drop(stream);
                }
            });
        }
    });
    address
}

fn trusting(certificate: &CertificateDer<'static>) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    Arc::new(roots)
}

fn unix_seconds(year: i32, month: u32, day: u32) -> i64 {
    chrono::NaiveDate::from_ymd_opt(year, month, day)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
        .timestamp()
}

#[tokio::test]
async fn a_tcp_check_connects_to_a_listening_port() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    assert_eq!(ReqwestClient.connect(request(address, true)).await, Ok(()));

    // The same address is refused before any connection when private
    // networks are not allowed.
    assert_eq!(
        ReqwestClient.connect(request(address, false)).await,
        Err("destination_blocked".to_string())
    );
    drop(listener);
    assert_eq!(
        ReqwestClient.connect(request(address, true)).await,
        Err("probe_connect_failed".to_string())
    );
}

#[tokio::test]
async fn a_tcp_check_resolves_a_host_name_and_names_one_that_does_not_resolve() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let named = |host: &str| ConnectRequest {
        host: host.to_string(),
        port,
        timeout: Duration::from_secs(5),
        allow_private: true,
    };

    let missing = ReqwestClient
        .connect(named("does-not-exist.invalid"))
        .await
        .unwrap_err();

    assert_eq!(missing, "dns_failed");
    let mut expired = named("127.0.0.1");
    expired.timeout = Duration::ZERO;
    assert_eq!(
        ReqwestClient.connect(expired).await,
        Err("dns_timeout".to_string())
    );
}

#[tokio::test]
async fn a_certificate_check_reads_the_expiry_of_a_certificate_it_trusts() {
    let (certificate, key) = certificate((2024, 1, 1), (2031, 3, 4));
    let roots = trusting(&certificate);
    let address = serve_tls(certificate.clone(), key).await;

    let expiry = certificate_not_after("127.0.0.1", address, roots.clone(), Duration::from_secs(5))
        .await
        .unwrap();

    assert_eq!(expiry, unix_seconds(2031, 3, 4));
    assert_eq!(not_after(certificate.as_ref()), Some(expiry));
    // The certificate also names localhost, and no other name.
    assert_eq!(
        certificate_not_after("localhost", address, roots.clone(), Duration::from_secs(5)).await,
        Ok(expiry)
    );
    assert_eq!(
        certificate_not_after("other.example", address, roots, Duration::from_secs(5)).await,
        Err("certificate_invalid".to_string())
    );
}

#[tokio::test]
async fn a_certificate_check_names_an_expired_certificate() {
    let (certificate, key) = certificate((2019, 1, 1), (2020, 1, 1));
    let roots = trusting(&certificate);
    let address = serve_tls(certificate, key).await;

    let outcome = certificate_not_after("127.0.0.1", address, roots, Duration::from_secs(5)).await;

    assert_eq!(outcome, Err("certificate_expired".to_string()));
}

#[tokio::test]
async fn a_certificate_check_refuses_a_certificate_no_public_authority_issued() {
    let (certificate, key) = certificate((2024, 1, 1), (2031, 3, 4));
    let address = serve_tls(certificate, key).await;

    // The client the check loop uses trusts only the public authorities.
    assert_eq!(
        ReqwestClient
            .certificate_expiry(request(address, true))
            .await,
        Err("certificate_invalid".to_string())
    );
    assert_eq!(
        ReqwestClient
            .certificate_expiry(request(address, false))
            .await,
        Err("destination_blocked".to_string())
    );
    assert!(!public_roots().is_empty());
}

#[tokio::test]
async fn a_certificate_check_names_a_server_that_does_not_speak_tls() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_address = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            held.push(stream);
        }
    });
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_address = plain.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok((mut stream, _)) = plain.accept().await {
            let _ = stream.write_all(b"220 mail.example ESMTP\r\n").await;
        }
    });
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_address = closed.local_addr().unwrap();
    drop(closed);

    let timed_out = certificate_not_after(
        "127.0.0.1",
        silent_address,
        public_roots(),
        Duration::from_millis(200),
    )
    .await;

    assert_eq!(timed_out, Err("probe_timeout".to_string()));
    assert_eq!(
        certificate_not_after(
            "127.0.0.1",
            plain_address,
            public_roots(),
            Duration::from_secs(5)
        )
        .await,
        Err("probe_tls_failed".to_string())
    );
    assert_eq!(
        certificate_not_after(
            "127.0.0.1",
            closed_address,
            public_roots(),
            Duration::from_secs(5)
        )
        .await,
        Err("probe_connect_failed".to_string())
    );
}
