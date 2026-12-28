//! Offline B-LT tests against a local stub that plays both TSA and OCSP responder.
//!
//! The canned responses in `fixtures/blt` do not match the generated keys: these
//! tests check what is requested and where it is embedded. Conformance is checked
//! against the EU DSS with `dss-client sign-*-lt` (see `dss-client/test-pki.sh`).
#![cfg(all(
    feature = "cades",
    feature = "pades",
    feature = "xades",
    feature = "jades",
    feature = "soft",
    feature = "tsp",
    feature = "ocsp"
))]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
};

use ades::{
    cades, jades, ocsp::OcspClient, pades, signer::Signer, signer::SoftSigner, tsp::TspClient,
    xades, AdesError, Certificate,
};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use sha1::{Digest, Sha1};

const TSR: &[u8] = include_bytes!("fixtures/blt/timestamp.tsr");
const OCSP_GOOD: &[u8] = include_bytes!("fixtures/blt/ocsp_good.der");
const OCSP_REVOKED: &[u8] = include_bytes!("fixtures/blt/ocsp_revoked.der");
const PDF: &[u8] = include_bytes!("fixtures/sample.pdf");

struct Fixture {
    signer: SoftSigner,
    issuer: Certificate,
    tsa: TspClient,
    ocsp: OcspClient,
    ocsp_requests: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn fixture(ocsp_response: &'static [u8]) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let ocsp_requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&ocsp_requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            serve(stream.unwrap(), ocsp_response, &log);
        }
    });
    Fixture {
        signer: SoftSigner::generate_ec().unwrap(),
        issuer: SoftSigner::generate_ec().unwrap().certificate().clone(),
        tsa: TspClient::new(&url),
        ocsp: OcspClient::with_url(&url),
        ocsp_requests,
    }
}

fn serve(mut stream: TcpStream, ocsp_response: &[u8], ocsp_requests: &Mutex<Vec<Vec<u8>>>) {
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    let (headers, body_start) = loop {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "connection closed before the end of the headers");
        request.extend_from_slice(&buf[..n]);
        if let Some(end) = find(&request, b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&request[..end]).to_lowercase();
            break (headers, end + 4);
        }
    };
    let length: usize = headers
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    while request.len() < body_start + length {
        let n = stream.read(&mut buf).unwrap();
        request.extend_from_slice(&buf[..n]);
    }

    let body = if headers.contains("application/ocsp-request") {
        let der = request[body_start..].to_vec();
        ocsp_requests.lock().unwrap().push(der);
        ocsp_response
    } else {
        TSR
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn asks_about_the_signer_with_the_real_issuer_and_about_the_tsa() {
    let f = fixture(OCSP_GOOD);
    cades::sign_lt(b"data", &f.signer, &f.issuer, &f.tsa, &f.ocsp).unwrap();

    let requests = f.ocsp_requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "one for the signer, one for the TSA");
    let issuer_key = &f.issuer.inner().tbs_certificate.subject_public_key_info;
    let issuer_key_hash = Sha1::digest(issuer_key.subject_public_key.raw_bytes());
    assert!(find(&requests[0], &issuer_key_hash).is_some());
    assert!(find(&requests[1], &[0x02, 0x02, 0x10, 0x03]).is_some());
}

#[test]
fn cades_embeds_the_full_ocsp_response_in_signed_data_crls() {
    let f = fixture(OCSP_GOOD);
    let cms = cades::sign_lt(b"data", &f.signer, &f.issuer, &f.tsa, &f.ocsp).unwrap();

    // otherRevInfoFormat id-ri-ocsp-response (a bare OID), then the OCSPResponse
    let mut expected = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02];
    expected.extend_from_slice(OCSP_GOOD);
    assert!(find(&cms, &expected).is_some());
    assert!(find(&cms, f.issuer.to_der()).is_some());
    // id-aa-ets-revocationValues is not allowed in baseline signatures
    let revocation_values = [
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x18,
    ];
    assert!(find(&cms, &revocation_values).is_none());
}

#[test]
fn pades_adds_a_dss_dictionary() {
    let f = fixture(OCSP_GOOD);
    let pdf = pades::sign_lt(PDF, &f.signer, &f.issuer, &f.tsa, &f.ocsp).unwrap();

    let doc = lopdf::Document::load_mem(&pdf).unwrap();
    let catalog = doc.catalog().unwrap();
    assert!(catalog.has(b"AcroForm"), "the signature field must survive");
    let dss_id = catalog.get(b"DSS").unwrap().as_reference().unwrap();
    let dss = doc.get_dictionary(dss_id).unwrap();
    let streams = |key: &[u8]| -> Vec<Vec<u8>> {
        let refs = dss.get(key).unwrap().as_array().unwrap();
        refs.iter()
            .map(|r| doc.get_object(r.as_reference().unwrap()).unwrap())
            .map(|o| o.as_stream().unwrap().content.clone())
            .collect()
    };
    assert_eq!(streams(b"OCSPs"), [OCSP_GOOD, OCSP_GOOD]);
    let signer_der = f.signer.certificate().to_der();
    assert_eq!(streams(b"Certs"), [signer_der, f.issuer.to_der()]);
}

#[test]
fn xades_embeds_certificate_and_revocation_values() {
    let f = fixture(OCSP_GOOD);
    let xml = xades::sign_lt(b"data", &f.signer, &f.issuer, &f.tsa, &f.ocsp).unwrap();
    let xml = String::from_utf8(xml).unwrap();

    let cert = Base64::encode_string(f.issuer.to_der());
    assert!(xml.contains(&format!("<xades:EncapsulatedX509Certificate>{cert}</")));
    let ocsp = Base64::encode_string(OCSP_GOOD);
    let value = format!("<xades:EncapsulatedOCSPValue>{ocsp}</");
    assert_eq!(xml.matches(&value).count(), 2);
}

#[test]
fn jades_embeds_x_vals_and_r_vals_as_pki_objects() {
    let f = fixture(OCSP_GOOD);
    let jws = jades::sign_lt(b"data", &f.signer, &f.issuer, &f.tsa, &f.ocsp).unwrap();
    let jws = String::from_utf8(jws).unwrap();

    let cert = Base64::encode_string(f.issuer.to_der());
    let ocsp = Base64::encode_string(OCSP_GOOD);
    for json in [
        format!(r#"{{"xVals":[{{"x509Cert":{{"val":"{cert}"}}}}]}}"#),
        format!(r#"{{"rVals":{{"ocspVals":[{{"val":"{ocsp}"}},{{"val":"{ocsp}"}}]}}}}"#),
    ] {
        assert!(jws.contains(&Base64UrlUnpadded::encode_string(json.as_bytes())));
    }
}

#[test]
fn revoked_certificate_is_an_error() {
    let f = fixture(OCSP_REVOKED);
    let result = cades::sign_lt(b"data", &f.signer, &f.issuer, &f.tsa, &f.ocsp);
    assert!(matches!(result, Err(AdesError::Ocsp(_))));
}

#[test]
fn unreachable_responder_is_an_error() {
    let f = fixture(OCSP_GOOD);
    let ocsp = OcspClient::with_url("http://127.0.0.1:1/");
    let result = cades::sign_lt(b"data", &f.signer, &f.issuer, &f.tsa, &ocsp);
    assert!(matches!(result, Err(AdesError::Ocsp(_))));
}

#[test]
fn certificate_without_ocsp_url_falls_back_to_bt() {
    let f = fixture(OCSP_GOOD);
    let ocsp = OcspClient::new();
    let xml = xades::sign_lt(b"data", &f.signer, &f.issuer, &f.tsa, &ocsp).unwrap();
    let xml = String::from_utf8(xml).unwrap();
    assert!(xml.contains("<xades:SignatureTimeStamp>"));
    assert!(!xml.contains("<xades:RevocationValues>"));
}
