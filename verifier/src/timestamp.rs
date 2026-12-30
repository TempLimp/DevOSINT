//! Offline RFC 3161 checks. Trust decisions follow OpenSSL's timestamp purpose, as Python's do.
//!
//! shortcut: stricter than Python for a signer that is also a CA, for a CA with directory name
//! constraints, and for some damage to certificates that the trust decision does not need (one label
//! in such a certificate is read more leniently). Bind OpenSSL instead if a real timestamp server
//! ever hits one of these; ten public servers tried on 2026-12-30 do not.

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::{DateTime, NaiveDateTime, Utc};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::{
    Any, BitString, Ia5StringRef, ObjectIdentifier, OctetString, PrintableStringRef, Utf8StringRef,
};
use der::{Decode, Encode, Sequence, Tag, Tagged};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
    UnixTime, alg_id,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use webpki::{
    EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, VerifiedPath,
    anchor_from_trusted_cert,
};
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::spki::AlgorithmIdentifierOwned;

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");

/// The other key purposes OpenSSL knows; like OpenSSL, unknown ones are ignored.
const OTHER_USAGES: [&str; 9] = [
    "1.3.6.1.5.5.7.3.1",
    "1.3.6.1.5.5.7.3.2",
    "1.3.6.1.5.5.7.3.3",
    "1.3.6.1.5.5.7.3.4",
    "1.3.6.1.5.5.7.3.9",
    "1.3.6.1.5.5.7.3.10",
    "1.3.6.1.4.1.311.10.3.3",
    "2.16.840.1.113730.4.1",
    "2.5.29.37.0",
];
/// The critical extensions a root may have: standard ones that OpenSSL handles.
const KNOWN_EXTENSIONS: [&str; 11] = [
    "2.5.29.14",
    "2.5.29.15",
    "2.5.29.17",
    "2.5.29.19",
    "2.5.29.30",
    "2.5.29.31",
    "2.5.29.32",
    "2.5.29.33",
    "2.5.29.36",
    "2.5.29.37",
    "2.5.29.54",
];
const RSA_PKCS1: [&str; 5] = [
    "1.2.840.113549.1.1.1",
    "1.2.840.113549.1.1.5",
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
];

/// certifi's copy of Mozilla's roots, as Python uses. The webpki-roots crates are not enough: they
/// leave out DigiCert Trusted Root G4, which signs evault's default timestamps.
const MOZILLA_ROOTS: &[u8] = include_bytes!("../cacert.pem");

/// Trusted certificates, each with its parsed form.
#[derive(Clone)]
pub struct Roots(Vec<(CertificateDer<'static>, Certificate)>);

impl Roots {
    /// Load Mozilla's roots plus those in ca_bundle.
    pub fn load(ca_bundle: Option<&Path>) -> Result<Self> {
        let mut roots = Self::parse(MOZILLA_ROOTS)?;
        if let Some(path) = ca_bundle {
            roots.extend(Self::parse(&fs::read(path)?).context("Unable to load PEM file")?);
        }
        Ok(Self(roots))
    }

    fn parse(pem: &[u8]) -> Result<Vec<(CertificateDer<'static>, Certificate)>> {
        let mut certificates = Vec::new();
        for der in CertificateDer::pem_slice_iter(pem) {
            let der = der.map_err(|e| anyhow!("{e}"))?;
            let parsed = Certificate::from_der(&der)?;
            certificates.push((der, parsed));
        }
        ensure!(!certificates.is_empty(), "no certificates found");
        Ok(certificates)
    }
}

#[derive(Sequence)]
struct TimeStampResp {
    status: PkiStatusInfo,
    #[asn1(optional = "true")]
    token: Option<ContentInfo>,
}

#[derive(Sequence)]
struct PkiStatusInfo {
    status: u8,
    #[asn1(optional = "true")]
    text: Option<Vec<String>>,
    #[asn1(optional = "true")]
    failure: Option<BitString>,
}

#[derive(Sequence)]
struct MessageImprint {
    algorithm: AlgorithmIdentifierOwned,
    hash: OctetString,
}

#[derive(Clone, Copy, Debug)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_oid(oid: ObjectIdentifier) -> Result<Self> {
        Ok(match oid.to_string().as_str() {
            "1.3.14.3.2.26" => Self::Sha1,
            "2.16.840.1.101.3.4.2.1" => Self::Sha256,
            "2.16.840.1.101.3.4.2.2" => Self::Sha384,
            "2.16.840.1.101.3.4.2.3" => Self::Sha512,
            other => bail!("Unsupported hash algorithm {other}"),
        })
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

// shortcut: certificates signed with Ed25519 or RSA-PSS are reported as BAD_TIMESTAMP; add them
// here when a timestamp server uses one. None of ten public servers tried on 2026-12-30 does.
#[derive(Clone, Copy, Debug)]
enum Key {
    Rsa,
    P256,
    P384,
    P521,
}

const KEYS: [Key; 4] = [Key::Rsa, Key::P256, Key::P384, Key::P521];
const HASHES: [Hash; 4] = [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512];

#[derive(Debug)]
struct Algorithm {
    key: Key,
    hash: Hash,
    key_id: AlgorithmIdentifier,
    signature_id: AlgorithmIdentifier,
}

const RSA_SHA1: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05\x05\x00");
const ECDSA_SHA1: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x07\x2a\x86\x48\xce\x3d\x04\x01");

fn algorithm(key: Key, hash: Hash) -> Algorithm {
    Algorithm {
        key,
        hash,
        key_id: match key {
            Key::Rsa => alg_id::RSA_ENCRYPTION,
            Key::P256 => alg_id::ECDSA_P256,
            Key::P384 => alg_id::ECDSA_P384,
            Key::P521 => alg_id::ECDSA_P521,
        },
        signature_id: match (key, hash) {
            (Key::Rsa, Hash::Sha1) => RSA_SHA1,
            (Key::Rsa, Hash::Sha256) => alg_id::RSA_PKCS1_SHA256,
            (Key::Rsa, Hash::Sha384) => alg_id::RSA_PKCS1_SHA384,
            (Key::Rsa, Hash::Sha512) => alg_id::RSA_PKCS1_SHA512,
            (_, Hash::Sha1) => ECDSA_SHA1,
            (_, Hash::Sha256) => alg_id::ECDSA_SHA256,
            (_, Hash::Sha384) => alg_id::ECDSA_SHA384,
            (_, Hash::Sha512) => alg_id::ECDSA_SHA512,
        },
    }
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let hash = self.hash.digest(message);
        // The elliptic curve crates refuse a hash much shorter than the key unless it is padded.
        let digest =
            |size: usize| [vec![0; size.saturating_sub(hash.len())], hash.clone()].concat();
        let valid = match self.key {
            Key::Rsa => {
                let padding = match self.hash {
                    Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
                    Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                    Hash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                    Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
                };
                RsaPublicKey::from_pkcs1_der(public_key)
                    .is_ok_and(|key| key.verify(padding, &hash, signature).is_ok())
            }
            Key::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .and_then(|key| {
                    key.verify_prehash(&digest(32), &p256::ecdsa::Signature::from_der(signature)?)
                })
                .is_ok(),
            Key::P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .and_then(|key| {
                    key.verify_prehash(&digest(48), &p384::ecdsa::Signature::from_der(signature)?)
                })
                .is_ok(),
            Key::P521 => p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .and_then(|key| {
                    key.verify_prehash(&digest(66), &p521::ecdsa::Signature::from_der(signature)?)
                })
                .is_ok(),
        };
        valid.then_some(()).ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_id
    }
}

/// OpenSSL only looks at the signer's extended key usage, which check_signer covers.
struct AnyUsage;

impl ExtendedKeyUsageValidator for AnyUsage {
    fn validate(&self, _: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

/// Return when a trusted TSA signed message. raw is its reply, as saved in manifest.json.tsr.
pub fn verify(raw: &[u8], message: &[u8], roots: &Roots) -> Result<DateTime<Utc>> {
    let reply = TimeStampResp::from_der(raw).context("not an RFC 3161 reply")?;
    ensure!(reply.status.status == 0, "PKIStatus is not GRANTED");
    let token = reply.token.context("the reply has no timestamp token")?;
    ensure!(
        token.content_type == SIGNED_DATA,
        "the token is not CMS SignedData"
    );
    let signed: SignedData = token
        .content
        .decode_as()
        .context("malformed CMS SignedData")?;
    ensure!(
        signed.encap_content_info.econtent_type == TST_INFO,
        "the token has no TSTInfo"
    );
    let content: OctetString = signed
        .encap_content_info
        .econtent
        .context("the token has no TSTInfo")?
        .decode_as()?;
    // TSTInfo: version, policy, messageImprint, serialNumber, genTime, then optional fields.
    let info = Vec::<Any>::from_der(content.as_bytes()).context("malformed TSTInfo")?;
    let [_, _, imprint, _, gen_time, ..] = &info[..] else {
        bail!("malformed TSTInfo")
    };
    let imprint: MessageImprint = imprint.decode_as()?;
    let signed_at = parse_time(gen_time.value()).context("malformed genTime")?;

    let [signer] = signed.signer_infos.0.as_slice() else {
        bail!("Expected exactly one SignerInfo")
    };
    let SignerIdentifier::IssuerAndSerialNumber(id) = &signer.sid else {
        bail!("the signer is not named by issuer and serial number")
    };
    let mut leaf = None;
    let mut others = Vec::new();
    for choice in signed.certificates.iter().flat_map(|set| set.0.iter()) {
        let CertificateChoices::Certificate(certificate) = choice else {
            bail!("Unknown certificate type")
        };
        check_encoding(certificate)?;
        let der = CertificateDer::from(certificate.to_der()?);
        let tbs = &certificate.tbs_certificate;
        if tbs.issuer == id.issuer && tbs.serial_number == id.serial_number {
            leaf = Some((der, certificate));
        } else {
            others.push((der, certificate));
        }
    }
    let (leaf_der, leaf) = leaf.context("No certificate found matching the SignerInfo")?;

    // The signature covers the signed attributes, and one of those covers the content.
    let hash = Hash::from_oid(signer.digest_alg.oid)?;
    ensure!(
        signed
            .digest_algorithms
            .iter()
            .any(|a| a.oid == signer.digest_alg.oid),
        "the signer's hash algorithm is not declared"
    );
    let labels = [&signer.digest_alg, &signer.signature_algorithm];
    ensure!(
        signed.digest_algorithms.iter().chain(labels).all(plain),
        "malformed algorithm"
    );
    let signed_bytes = match &signer.signed_attrs {
        Some(attributes) => {
            let digest = attributes.iter().find(|a| a.oid == MESSAGE_DIGEST);
            let digest: OctetString = digest
                .and_then(|a| a.values.get(0))
                .context("the token has no message digest")?
                .decode_as()?;
            ensure!(
                digest.as_bytes() == hash.digest(content.as_bytes()),
                "digest failure"
            );
            let sorted = attributes.to_der()?;
            let as_sent = raw
                .windows(sorted.len() - 1)
                .any(|bytes| bytes == &sorted[1..]);
            ensure!(as_sent, "the signed attributes are not in DER order");
            sorted
        }
        None => content.as_bytes().to_vec(),
    };
    let key = &leaf.tbs_certificate.subject_public_key_info;
    let key_id = key.algorithm.to_der()?;
    let key = key.subject_public_key.raw_bytes();
    let valid = KEYS.into_iter().map(|k| algorithm(k, hash)).any(|a| {
        // key_id is a whole SEQUENCE; the constants leave out its two header bytes.
        key_id.get(2..) == Some(a.key_id.as_ref())
            && a.verify_signature(key, &signed_bytes, signer.signature.as_bytes())
                .is_ok()
    });
    ensure!(valid, "signature failure");

    check_signer(leaf)?;
    check_chain(&leaf_der, &others, signed_at, roots)?;

    // Python supports only these for the message itself.
    let hash = Hash::from_oid(imprint.algorithm.oid)?;
    ensure!(
        !matches!(hash, Hash::Sha1),
        "Unsupported hash algorithm SHA-1"
    );
    ensure!(
        imprint.hash.as_bytes() == hash.digest(message),
        "Mismatch between messages"
    );
    Ok(signed_at)
}

/// Whether an algorithm that takes no parameters indeed has none.
fn plain(algorithm: &AlgorithmIdentifierOwned) -> bool {
    let oid = algorithm.oid.to_string();
    let takes_none = Hash::from_oid(algorithm.oid).is_ok()
        || RSA_PKCS1.contains(&oid.as_str())
        || oid.starts_with("1.2.840.10045.4.");
    !takes_none || algorithm.parameters.as_ref().is_none_or(|p| p.is_null())
}

/// Refuse what Python's parsers refuse in any certificate, even one that is not needed for trust.
fn check_encoding(certificate: &Certificate) -> Result<()> {
    let tbs = &certificate.tbs_certificate;
    let labels = [&certificate.signature_algorithm, &tbs.signature];
    ensure!(
        labels
            .into_iter()
            .chain([&tbs.subject_public_key_info.algorithm])
            .all(plain)
            && certificate.signature.unused_bits() == 0,
        "malformed certificate"
    );
    for part in [&tbs.issuer, &tbs.subject]
        .into_iter()
        .flat_map(|n| &n.0)
        .flat_map(|r| r.0.iter())
    {
        let value = &part.value;
        let valid = match value.tag() {
            Tag::PrintableString => PrintableStringRef::try_from(value).is_ok(),
            Tag::Ia5String => Ia5StringRef::try_from(value).is_ok(),
            Tag::Utf8String => Utf8StringRef::try_from(value).is_ok(),
            Tag::NumericString => value
                .value()
                .iter()
                .all(|b| b.is_ascii_digit() || *b == b' '),
            Tag::TeletexString | Tag::BmpString | Tag::VisibleString => true,
            _ => false,
        };
        ensure!(valid, "malformed name in a certificate");
    }
    Ok(())
}

/// Parse a GeneralizedTime in DER form. Python drops fractions of a second, so this does too.
fn parse_time(value: &[u8]) -> Option<DateTime<Utc>> {
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    let (seconds, fraction) = text.split_once('.').unwrap_or((text, "1"));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if seconds.len() != 14 || !digits(seconds) || &seconds[12..] > "59" {
        return None;
    }
    if !(1..=9).contains(&fraction.len()) || !digits(fraction) || fraction.ends_with('0') {
        return None;
    }
    Some(
        NaiveDateTime::parse_from_str(seconds, "%Y%m%d%H%M%S")
            .ok()?
            .and_utc(),
    )
}

/// RFC 3161 2.3: the signer's certificate must be for timestamping only.
fn check_signer(leaf: &Certificate) -> Result<()> {
    let (critical, usage) = leaf
        .tbs_certificate
        .get::<ExtendedKeyUsage>()?
        .context("the signer's certificate has no extended key usage")?;
    ensure!(
        critical
            && usage.0.contains(&TIME_STAMPING)
            && !usage
                .0
                .iter()
                .any(|oid| OTHER_USAGES.contains(&oid.to_string().as_str())),
        "the signer's certificate is not for timestamping only"
    );
    if let Some((_, usage)) = leaf.tbs_certificate.get::<KeyUsage>()? {
        let signing = KeyUsages::DigitalSignature | KeyUsages::NonRepudiation;
        ensure!(
            !usage.0.is_disjoint(signing) && (usage.0 - signing).is_empty(),
            "the signer's certificate has the wrong key usage"
        );
    }
    Ok(())
}

/// Whether certificate may issue others, by OpenSSL's rules. webpki checks intermediates further,
/// but takes roots as given.
fn is_ca(certificate: &Certificate) -> bool {
    let tbs = &certificate.tbs_certificate;
    let (Ok(usage), Ok(constraints)) = (tbs.get::<KeyUsage>(), tbs.get::<BasicConstraints>())
    else {
        return false;
    };
    let mut extensions = tbs.extensions.iter().flatten();
    usage
        .as_ref()
        .is_none_or(|(_, usage)| usage.key_cert_sign())
        && constraints.map_or(tbs.version == Version::V1 || usage.is_some(), |(_, c)| c.ca)
        && extensions
            .all(|e| !e.critical || KNOWN_EXTENSIONS.contains(&e.extn_id.to_string().as_str()))
}

/// Check that leaf leads to a trusted root, with every certificate valid at the signing time.
fn check_chain(
    leaf: &CertificateDer<'_>,
    others: &[(CertificateDer<'_>, &Certificate)],
    signed_at: DateTime<Utc>,
    roots: &Roots,
) -> Result<()> {
    let time = Duration::from_secs(signed_at.timestamp().try_into()?);
    let mut anchors = Vec::new();
    let mut path_limits = Vec::new();
    let mut intermediates: Vec<CertificateDer<'_>> = Vec::new();
    for (der, certificate) in &roots.0 {
        let tbs = &certificate.tbs_certificate;
        let (from, until) = (tbs.validity.not_before, tbs.validity.not_after);
        if tbs.subject != tbs.issuer {
            intermediates.push(der.clone());
        } else if from.to_unix_duration() <= time && time <= until.to_unix_duration() {
            if der == leaf {
                return Ok(());
            }
            if is_ca(certificate) {
                anchors.push(anchor_from_trusted_cert(der)?);
                let limit = tbs
                    .get::<BasicConstraints>()?
                    .and_then(|(_, c)| c.path_len_constraint);
                path_limits.push(limit);
            }
        }
    }
    intermediates.extend(
        others
            .iter()
            .filter(|(_, c)| is_ca(c))
            .map(|(der, _)| der.clone()),
    );
    let algorithms: Vec<Algorithm> = KEYS
        .into_iter()
        .flat_map(|key| HASHES.map(|hash| algorithm(key, hash)))
        .collect();
    let algorithms: Vec<&dyn SignatureVerificationAlgorithm> =
        algorithms.iter().map(|a| a as _).collect();
    let within_limit = |path: &VerifiedPath<'_>| {
        let root = anchors
            .iter()
            .position(|anchor| std::ptr::eq(anchor, path.anchor()));
        match root.and_then(|i| path_limits[i]) {
            Some(limit) if path.intermediate_certificates().count() > limit.into() => {
                Err(webpki::Error::PathLenConstraintViolated)
            }
            _ => Ok(()),
        }
    };
    EndEntityCert::try_from(leaf)?
        .verify_for_usage(
            &algorithms,
            &anchors,
            &intermediates,
            UnixTime::since_unix_epoch(time),
            AnyUsage,
            None,
            Some(&within_limit),
        )
        .context("Error while verifying certificates")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = include_bytes!("../../tests/data/digicert/manifest.json");
    const REPLY: &[u8] = include_bytes!("../../tests/data/digicert/manifest.json.tsr");

    #[test]
    fn real_digicert_reply_verifies_offline() {
        let roots = Roots::load(None).unwrap();
        let signed_at = verify(REPLY, MESSAGE, &roots).unwrap();
        assert_eq!(signed_at.to_rfc3339(), "2026-12-30T09:01:28+00:00");

        let error = verify(REPLY, b"{\"probe\":2}", &roots).unwrap_err();
        assert_eq!(error.to_string(), "Mismatch between messages");
        let error = verify(REPLY, MESSAGE, &Roots(Vec::new())).unwrap_err();
        assert_eq!(error.to_string(), "Error while verifying certificates");
    }

    #[test]
    fn times_with_fractions_are_read_and_odd_ones_refused() {
        let time = |text: &str| parse_time(text.as_bytes()).map(|t| t.to_rfc3339());
        assert_eq!(
            time("20261230090128.75Z").unwrap(),
            "2026-12-30T09:01:28+00:00"
        );
        for odd in [
            "20261230090128",
            "20261230090128.Z",
            "20261230090128.50Z",
            "20261230090160Z",
            "202612300901Z",
            "20261330090128Z",
        ] {
            assert_eq!(time(odd), None, "{odd}");
        }
    }
}
