//! Reads when a server's TLS certificate expires, for the `tls_expiry` check.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{CertificateError, ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// The certificate authorities a public server's certificate must chain to.
pub fn public_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            Arc::new(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
        })
        .clone()
}

/// Connects to `address`, completes a handshake that verifies the server's
/// certificate for `host` against `roots`, and returns the certificate's
/// expiry as a Unix time in seconds.
///
/// A certificate that fails verification is `certificate_expired` or
/// `certificate_invalid`. Nothing is read from a certificate that failed.
pub async fn certificate_not_after(
    host: &str,
    address: SocketAddr,
    roots: Arc<RootCertStore>,
    timeout: Duration,
) -> Result<i64, String> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| "probe_tls_name_invalid")?;
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| "probe_tls_failed")?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let handshake = async {
        let stream = TcpStream::connect(address)
            .await
            .map_err(|_| "probe_connect_failed".to_string())?;
        TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .map_err(|error| handshake_code(&error).to_string())
    };
    let stream = tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| "probe_timeout".to_string())??;
    let (_, session) = stream.get_ref();
    let leaf = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("certificate_missing")?;
    not_after(leaf.as_ref()).ok_or_else(|| "certificate_unreadable".to_string())
}

fn handshake_code(error: &std::io::Error) -> &'static str {
    let tls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        )) => "certificate_expired",
        Some(rustls::Error::InvalidCertificate(_)) => "certificate_invalid",
        _ => "probe_tls_failed",
    }
}

/// Reads `notAfter` from a DER certificate.
///
/// The handshake has already parsed and verified this certificate. This
/// walks only as far as the validity period: the certificate is a SEQUENCE
/// whose first element, the TBS certificate, is a SEQUENCE of an optional
/// version, the serial number, the signature algorithm, the issuer and then
/// the validity, itself a SEQUENCE of `notBefore` and `notAfter`.
pub fn not_after(certificate: &[u8]) -> Option<i64> {
    const SEQUENCE: u8 = 0x30;
    const VERSION: u8 = 0xa0;
    let (tag, certificate, _) = element(certificate)?;
    let (tbs_tag, mut tbs, _) = element(certificate)?;
    if tag != SEQUENCE || tbs_tag != SEQUENCE {
        return None;
    }
    if tbs.first() == Some(&VERSION) {
        tbs = element(tbs)?.2;
    }
    // Serial number, signature algorithm, issuer.
    for _ in 0..3 {
        tbs = element(tbs)?.2;
    }
    let (validity_tag, validity, _) = element(tbs)?;
    if validity_tag != SEQUENCE {
        return None;
    }
    let after_not_before = element(validity)?.2;
    let (time_tag, time, _) = element(after_not_before)?;
    time_seconds(time_tag, time)
}

/// Splits one DER element off the front: its tag, its contents and the rest.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        let length = bytes
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, rest) = rest.split_at(length);
    Some((tag, contents, rest))
}

/// A certificate time is `YYMMDDHHMMSSZ` (UTCTime) through 2049 and
/// `YYYYMMDDHHMMSSZ` (GeneralizedTime) from 2050.
fn time_seconds(tag: u8, value: &[u8]) -> Option<i64> {
    const UTC_TIME: u8 = 0x17;
    const GENERALIZED_TIME: u8 = 0x18;
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, text.len()) {
        (UTC_TIME, 12) => {
            let year: i32 = text[..2].parse().ok()?;
            (
                if year >= 50 { 1900 + year } else { 2000 + year },
                &text[2..],
            )
        }
        (GENERALIZED_TIME, 14) => (text[..4].parse().ok()?, &text[4..]),
        _ => return None,
    };
    let field = |at: usize| rest[at..at + 2].parse::<u32>().ok();
    let moment = chrono::NaiveDate::from_ymd_opt(year, field(0)?, field(2)?)?.and_hms_opt(
        field(4)?,
        field(6)?,
        field(8)?,
    )?;
    Some(moment.and_utc().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match contents.len() {
            length if length < 0x80 => out.push(length as u8),
            length if length < 0x100 => out.extend([0x81, length as u8]),
            length if length < 0x1_0000 => out.extend([0x82, (length >> 8) as u8, length as u8]),
            length => out.extend([
                0x83,
                (length >> 16) as u8,
                (length >> 8) as u8,
                length as u8,
            ]),
        }
        out.extend_from_slice(contents);
        out
    }

    /// The outline of a certificate with the given validity times.
    fn outline(version: bool, not_before: &[u8], not_after: &[u8], padding: usize) -> Vec<u8> {
        let mut tbs = Vec::new();
        if version {
            tbs.extend(der(0xa0, &der(0x02, &[2])));
        }
        tbs.extend(der(0x02, &[0x01, 0x02, 0x03]));
        tbs.extend(der(0x30, &der(0x06, &[0x2a, 0x86, 0x48])));
        tbs.extend(der(0x30, &vec![0x31; padding]));
        tbs.extend(der(0x30, &[not_before, not_after].concat()));
        tbs.extend(der(0x30, &[]));
        let mut certificate = der(0x30, &tbs);
        certificate.extend(der(0x30, &[]));
        certificate.extend(der(0x03, &[0x00]));
        der(0x30, &certificate)
    }

    #[test]
    fn the_expiry_is_read_from_either_time_form() {
        let before = der(0x17, b"240101000000Z");
        // 2031-03-04 05:06:07 UTC.
        let utc = der(0x17, b"310304050607Z");
        for (version, padding) in [(true, 10), (false, 10), (true, 200), (true, 70_000)] {
            assert_eq!(
                not_after(&outline(version, &before, &utc, padding)),
                Some(1_930_367_167),
                "{version} {padding}"
            );
        }
        // UTCTime years 50 to 99 are in the 1900s.
        let old = der(0x17, b"991231235959Z");
        assert_eq!(
            not_after(&outline(true, &before, &old, 10)),
            Some(946_684_799)
        );
        // 2050-01-01 00:00:00 UTC must be written as GeneralizedTime.
        let general = der(0x18, b"20500101000000Z");
        assert_eq!(
            not_after(&outline(true, &before, &general, 10)),
            Some(2_524_608_000)
        );
    }

    #[test]
    fn anything_that_is_not_a_certificate_outline_is_refused() {
        let before = der(0x17, b"240101000000Z");
        let after = der(0x17, b"310304050607Z");
        let good = outline(true, &before, &after, 10);
        assert!(not_after(&good).is_some());

        for cut in [0, 1, 2, 10, good.len() / 2] {
            assert_eq!(not_after(&good[..cut]), None, "{cut}");
        }
        for bad_time in [
            &b"310304050607"[..],
            b"3103040506Z",
            b"31030405060Z7",
            b"311304050607Z",
            b"310230050607Z",
            b"310304250607Z",
            b"3103040506+7Z",
        ] {
            let time = der(0x17, bad_time);
            assert_eq!(not_after(&outline(true, &before, &time, 10)), None);
        }
        // The wrong tag for a time, and a wrong length for the right tag.
        let integer = der(0x02, b"310304050607Z");
        assert_eq!(not_after(&outline(true, &before, &integer, 10)), None);
        let short_general = der(0x18, b"310304050607Z");
        assert_eq!(not_after(&outline(true, &before, &short_general, 10)), None);
        assert_eq!(not_after(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(not_after(&[0x30, 0x80]), None);
        assert_eq!(not_after(b"not a certificate"), None);
    }
}
