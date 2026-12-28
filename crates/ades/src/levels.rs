//! AdES signature levels B-T, B-LT, B-LTA.
//!
//! These functions take an existing B-B CMS `ContentInfo` (DER) and augment
//! it with unsigned attributes required by each level.

use crate::{certificate::Certificate, error::AdesError};

// OID id-aa-signatureTimeStampToken (ETSI EN 319 122-1 §5.2.7)
const ID_AA_SIGNATURE_TIME_STAMP_TOKEN: &str = "1.2.840.113549.1.9.16.2.14";
// OID id-aa-ets-revocationValues (ETSI EN 319 122-1 §5.2.8)
const ID_AA_ETS_REVOCATION_VALUES: &str = "1.2.840.113549.1.9.16.2.24";
// OID id-ri-ocsp-response (RFC 5940 §2.1)
const ID_RI_OCSP_RESPONSE: &str = "1.3.6.1.5.5.7.16.2";

/// Upgrades a CAdES/PAdES B-B CMS to **B-T** by adding a signature timestamp.
///
/// `tst_der` is the DER-encoded `TimeStampToken` (CMS `ContentInfo`) returned
/// by a TSA. It is inserted as the unsigned attribute
/// `id-aa-signatureTimeStampToken` (over the `SignatureValue` bytes).
///
/// # Errors
///
/// Returns [`AdesError`] if the CMS cannot be parsed or re-encoded.
pub fn add_signature_timestamp(cms_der: &[u8], tst_der: &[u8]) -> Result<Vec<u8>, AdesError> {
    use const_oid::ObjectIdentifier;
    use der::asn1::SetOfVec;
    use der::{Any, Decode};
    use x509_cert::attr::Attribute;

    let oid = ObjectIdentifier::new_unwrap(ID_AA_SIGNATURE_TIME_STAMP_TOKEN);
    let attr = Attribute {
        oid,
        values: {
            let mut set = SetOfVec::<Any>::new();
            set.insert(Any::from_der(tst_der)?)?;
            set
        },
    };
    add_unsigned_attr_to_cms(cms_der, attr)
}

/// Upgrades a CAdES B-T CMS to **B-LT** by embedding validation data.
///
/// Following ETSI EN 319 122-1 §6.3, `certs` (typically the issuer of the
/// signing certificate) are added to `SignedData.certificates` and the OCSP
/// responses to `SignedData.crls`, as RFC 5940 `id-ri-ocsp-response` values.
///
/// Each item of `ocsp_responses` is a complete DER-encoded `OCSPResponse`, as
/// returned by `OcspClient::raw_response`. To reach B-LT they must cover the
/// signing certificate and the TSA certificate of the timestamp.
///
/// Call this last: the `cms` crate cannot parse the resulting `crls` field, so
/// the other functions in this module reject the output.
///
/// # Errors
///
/// Returns [`AdesError`] if the CMS cannot be parsed or re-encoded.
///
/// # Example
///
/// ```no_run
/// use ades::{levels, Certificate};
///
/// # fn run(bt: &[u8], issuer: Certificate, ocsp: &[Vec<u8>]) -> Result<(), ades::AdesError> {
/// let blt = levels::add_validation_data(bt, &[issuer], ocsp)?;
/// # Ok(())
/// # }
/// ```
pub fn add_validation_data(
    cms_der: &[u8],
    certs: &[Certificate],
    ocsp_responses: &[Vec<u8>],
) -> Result<Vec<u8>, AdesError> {
    use cms::{
        cert::CertificateChoices,
        content_info::{CmsVersion, ContentInfo},
        signed_data::{CertificateSet, SignedData},
    };
    use const_oid::ObjectIdentifier;
    use der::{Any, Decode, Encode};

    let ci = ContentInfo::from_der(cms_der)?;
    let mut sd = SignedData::from_der(&ci.content.to_der()?)?;

    let mut cert_set = sd
        .certificates
        .take()
        .unwrap_or_else(|| CertificateSet(Default::default()));
    for cert in certs {
        let choice = CertificateChoices::Certificate(cert.inner().clone());
        if !cert_set.0.iter().any(|c| *c == choice) {
            cert_set.0.insert(choice)?;
        }
    }
    sd.certificates = Some(cert_set);

    // RFC 5652 §5.1: version is 5 when `crls` contains an "other" format.
    sd.version = CmsVersion::V5;

    // `crls` is encoded by hand: `cms` 0.2 declares `otherRevInfoFormat` as an
    // AlgorithmIdentifier, but RFC 5652 §10.2.1 defines it as a bare OID.
    let mut revocation_infos = Vec::new();
    if let Some(existing) = sd.crls.take() {
        for info in existing.0.iter() {
            revocation_infos.push(info.to_der()?);
        }
    }
    for response in ocsp_responses {
        let mut other = ObjectIdentifier::new_unwrap(ID_RI_OCSP_RESPONSE).to_der()?;
        other.extend_from_slice(response);
        revocation_infos.push(der_ctx_tag(0xa1, &other)); // other [1] IMPLICIT
    }
    revocation_infos.sort(); // DER SET OF ordering
    let crls = der_ctx_tag(0xa1, &revocation_infos.concat()); // crls [1] IMPLICIT

    // `crls` goes right before `signerInfos`, the last field of SignedData.
    let sd_any = Any::encode_from(&sd)?;
    let fields = sd_any.value();
    let split = fields.len() - sd.signer_infos.to_der()?.len();
    let new_sd = der_tlv(0x30, &[&fields[..split], &crls, &fields[split..]].concat());

    let new_ci = ContentInfo {
        content_type: ci.content_type,
        content: Any::from_der(&new_sd)?,
    };
    Ok(new_ci.to_der()?)
}

/// Adds OCSP revocation data as the `id-aa-ets-revocationValues` unsigned attribute.
///
/// This attribute belongs to the CAdES extended (E-X-L) forms. It does **not**
/// produce a baseline B-LT signature; use [`add_validation_data`] for that.
///
/// `ocsp_resp_der` is the DER-encoded `BasicOCSPResponse` (the raw bytes
/// inside the OCSP `responseBytes.response` OCTET STRING).
///
/// # Errors
///
/// Returns [`AdesError`] if the CMS cannot be parsed or re-encoded.
pub fn add_revocation_values(cms_der: &[u8], ocsp_resp_der: &[u8]) -> Result<Vec<u8>, AdesError> {
    use const_oid::ObjectIdentifier;
    use der::asn1::SetOfVec;
    use der::{Any, Decode};
    use x509_cert::attr::Attribute;

    // RevocationValues ::= SEQUENCE {
    //   ocspValues  [1] SEQUENCE OF BasicOCSPResponse OPTIONAL
    // }
    // BasicOCSPResponse is already a SEQUENCE: it is the SEQUENCE OF element as is.
    let ocsp_values_inner = der_tlv(0x30, ocsp_resp_der); // SEQUENCE OF BasicOCSPResponse
    let ocsp_values = der_ctx_tag(0xa1, &ocsp_values_inner); // [1] EXPLICIT
    let rev_values_der = der_tlv(0x30, &ocsp_values); // RevocationValues SEQUENCE

    let oid = ObjectIdentifier::new_unwrap(ID_AA_ETS_REVOCATION_VALUES);
    let attr = Attribute {
        oid,
        values: {
            let mut set = SetOfVec::<Any>::new();
            set.insert(Any::from_der(&rev_values_der)?)?;
            set
        },
    };
    add_unsigned_attr_to_cms(cms_der, attr)
}

/// Extracts the signature `TimeStampToken` of a B-T CMS.
#[cfg(all(
    any(feature = "cades", feature = "pades"),
    feature = "tsp",
    feature = "ocsp"
))]
pub(crate) fn signature_timestamp(cms_der: &[u8]) -> Result<Vec<u8>, AdesError> {
    use cms::{content_info::ContentInfo, signed_data::SignedData};
    use der::{Decode, Encode};

    let ci = ContentInfo::from_der(cms_der)?;
    let sd = SignedData::from_der(&ci.content.to_der()?)?;
    let token = sd
        .signer_infos
        .0
        .iter()
        .flat_map(|si| si.unsigned_attrs.iter().flat_map(|attrs| attrs.iter()))
        .find(|attr| attr.oid.to_string() == ID_AA_SIGNATURE_TIME_STAMP_TOKEN)
        .and_then(|attr| attr.values.iter().next())
        .ok_or(AdesError::NotImplemented("CMS has no signature timestamp"))?;
    Ok(token.to_der()?)
}

// ---------------------------------------------------------------------------
// Core: decode CMS → add unsigned attr → re-encode
// ---------------------------------------------------------------------------

fn add_unsigned_attr_to_cms(
    cms_der: &[u8],
    attr: x509_cert::attr::Attribute,
) -> Result<Vec<u8>, AdesError> {
    use cms::{
        content_info::ContentInfo,
        signed_data::{SignedData, SignerInfos},
    };
    use der::{Any, Decode, Encode};

    // Decode ContentInfo
    let ci = ContentInfo::from_der(cms_der)?;

    // Decode SignedData from content Any
    let sd_der = ci.content.to_der()?;
    let mut sd = SignedData::from_der(&sd_der)?;

    // Get first SignerInfo, round-trip through DER to get owned value
    let si_der = sd
        .signer_infos
        .0
        .as_ref()
        .first()
        .ok_or(AdesError::NotImplemented("CMS has no signer infos"))?
        .to_der()?;

    let mut si = cms::signed_data::SignerInfo::from_der(&si_der)?;

    // Add unsigned attribute
    let mut unsigned = si.unsigned_attrs.take().unwrap_or_default();
    unsigned.insert(attr)?;
    si.unsigned_attrs = Some(unsigned);

    // Rebuild SignerInfos with the updated SignerInfo
    let mut new_si_set = SignerInfos(Default::default());
    new_si_set.0.insert(si)?;
    sd.signer_infos = new_si_set;

    // Re-encode SignedData → ContentInfo
    let new_sd_der = sd.to_der()?;
    let new_ci = ContentInfo {
        content_type: ci.content_type,
        content: Any::from_der(&new_sd_der)?,
    };

    Ok(new_ci.to_der()?)
}

// ---------------------------------------------------------------------------
// Minimal DER helpers
// ---------------------------------------------------------------------------

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = vec![tag];
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else if len < 65536 {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, (len & 0xff) as u8]);
    } else {
        out.extend_from_slice(&[
            0x83,
            (len >> 16) as u8,
            (len >> 8) as u8,
            (len & 0xff) as u8,
        ]);
    }
    out.extend_from_slice(value);
    out
}

fn der_ctx_tag(tag: u8, value: &[u8]) -> Vec<u8> {
    der_tlv(tag, value)
}
