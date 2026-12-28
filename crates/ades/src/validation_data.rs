//! Collects the revocation data that a B-LT signature has to embed.

use cms::{
    cert::CertificateChoices, content_info::ContentInfo, signed_data::SignedData,
    signed_data::SignerIdentifier,
};
use der::{Decode, Encode};

use crate::{certificate::Certificate, error::AdesError, ocsp::OcspClient};

/// Fetches the OCSP responses for the signing certificate and for the
/// certificate of the TSA that issued `tst_der`.
///
/// Both are required: a B-LT signature must carry validation data for its
/// timestamp too. Returns `Ok(None)` when the signing certificate has no OCSP
/// responder, in which case the caller falls back to B-T.
pub(crate) fn collect_ocsp_responses(
    signing_cert: &Certificate,
    issuer: &Certificate,
    tst_der: &[u8],
    ocsp: &OcspClient,
) -> Result<Option<Vec<Vec<u8>>>, AdesError> {
    if !ocsp.has_responder(signing_cert) {
        return Ok(None);
    }
    let mut responses = vec![ocsp.good_response(signing_cert, issuer)?];

    let (tsa_cert, mut candidates) = tsa_certificates(tst_der)?;
    let tsa_tbs = &tsa_cert.inner().tbs_certificate;
    if tsa_tbs.issuer != tsa_tbs.subject {
        candidates.push(issuer.clone());
        let tsa_issuer = candidates
            .iter()
            .find(|c| c.inner().tbs_certificate.subject == tsa_tbs.issuer)
            .ok_or_else(|| {
                AdesError::Ocsp("the timestamp does not include the TSA issuer certificate".into())
            })?;
        responses.push(ocsp.good_tsa_response(&tsa_cert, tsa_issuer)?);
    }
    Ok(Some(responses))
}

/// Returns the TSA signing certificate and every certificate in the token.
fn tsa_certificates(tst_der: &[u8]) -> Result<(Certificate, Vec<Certificate>), AdesError> {
    let ci = ContentInfo::from_der(tst_der)?;
    let sd = SignedData::from_der(&ci.content.to_der()?)?;

    let mut certs = Vec::new();
    for choice in sd.certificates.iter().flat_map(|set| set.0.iter()) {
        if let CertificateChoices::Certificate(cert) = choice {
            certs.push(Certificate::from_der(&cert.to_der()?)?);
        }
    }

    let sid = sd.signer_infos.0.as_ref().first().map(|si| &si.sid);
    let tsa_cert = certs
        .iter()
        .find(|c| {
            let tbs = &c.inner().tbs_certificate;
            matches!(sid, Some(SignerIdentifier::IssuerAndSerialNumber(id))
                if id.issuer == tbs.issuer && id.serial_number == tbs.serial_number)
        })
        .cloned()
        .ok_or_else(|| {
            AdesError::Tsp("the timestamp does not include the TSA certificate".into())
        })?;
    Ok((tsa_cert, certs))
}
