//! Valida firmas AdES contra el servicio REST del validador DSS de la Comisión Europea.
//!
//! # Uso
//!
//! ```text
//! # CAdES detached (firma .p7s + documento original)
//! dss-client cades firma.p7s original.txt
//!
//! # Con política que ignora cadena de confianza (para certificados de test)
//! dss-client --no-trust cades firma.p7s original.txt
//!
//! # PAdES (PDF firmado)
//! dss-client pades documento_firmado.pdf
//!
//! # Generar CAdES B-B en memoria y validar contra DSS
//! dss-client --no-trust sign-cades-bb [original.txt]
//!
//! # Generar CAdES B-B con clave EC (ECDSA P-256) en memoria y validar contra DSS
//! dss-client --no-trust sign-cades-ec-bb [original.txt]
//!
//! # Generar PAdES B-B en memoria y validar contra DSS
//! dss-client --no-trust sign-pades-bb documento.pdf
//!
//! # Generar CAdES B-T en memoria y validar contra DSS
//! dss-client --no-trust sign-cades-t [original.txt]
//!
//! # Generar PAdES B-T en memoria y validar contra DSS
//! dss-client --no-trust sign-pades-t documento.pdf
//!
//! # Firmar con token PKCS#11 (DNIe, HSM, SoftHSM2) y validar contra DSS
//! dss-client --no-trust sign-pkcs11-cades-bb <lib.so> <slot> <pin> <label> [original.txt]
//! dss-client --no-trust sign-pkcs11-pades-bb <lib.so> <slot> <pin> <label> <documento.pdf>
//! dss-client --no-trust sign-pkcs11-cades-t  <lib.so> <slot> <pin> <label> [original.txt]
//! ```
//!
//! Sale con código 0 si DSS responde TOTAL_PASSED, con código 1 en cualquier otro caso.

use ades::{
    cades, jades, pades,
    pkcs11::Pkcs11Signer,
    signer::{Signer, SoftSigner},
    tsp::TspClient,
    xades,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::{env, fs, path::Path, process};

const FREETSA_URL: &str = ades::tsp::client::FREETSA_URL;

/// TSA local que levanta `test-pki.sh`, usada por los comandos sign-*-lt.
const LOCAL_TSA_URL: &str = "http://127.0.0.1:2563/";

const DSS_BASE_URL: &str =
    "https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/services/rest";

/// Política DSS con requisitos de cadena de confianza desactivados.
/// Útil para validar firmas con certificados autofirmados o de test.
const NO_TRUST_POLICY_XML: &[u8] = include_bytes!("no_trust_policy.xml");

// ---------------------------------------------------------------------------
// Tipos de resultado
// ---------------------------------------------------------------------------

struct ValidationResult {
    indication: String,
    sub_indication: Option<String>,
    sig_format: Option<String>,
    errors: Vec<String>,
    warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Cliente DSS
// ---------------------------------------------------------------------------

struct DssClient {
    base_url: String,
    no_trust: bool,
}

impl DssClient {
    fn new(base_url: &str, no_trust: bool) -> Self {
        Self {
            base_url: base_url.to_owned(),
            no_trust,
        }
    }

    fn policy_field(&self) -> Value {
        if self.no_trust {
            serde_json::json!({
                "bytes": STANDARD.encode(NO_TRUST_POLICY_XML),
                "name": "no-trust-policy.xml"
            })
        } else {
            Value::Null
        }
    }

    /// Valida una firma CAdES.
    ///
    /// `original` es necesario solo para firmas detached (sin contenido embebido).
    fn validate_cades(
        &self,
        sig: &[u8],
        sig_name: &str,
        original: Option<(&[u8], &str)>,
    ) -> Result<ValidationResult, String> {
        let mut body = serde_json::json!({
            "signedDocument": remote_document(sig, sig_name),
            "policy": self.policy_field(),
            "tokenExtractionStrategy": "NONE"
        });

        if let Some((orig_bytes, orig_name)) = original {
            body["originalDocuments"] = serde_json::json!([remote_document(orig_bytes, orig_name)]);
        }

        self.post_validate(body)
    }

    /// Valida una firma PAdES (PDF con firma embebida).
    fn validate_pades(&self, sig: &[u8], sig_name: &str) -> Result<ValidationResult, String> {
        let body = serde_json::json!({
            "signedDocument": remote_document(sig, sig_name),
            "policy": self.policy_field(),
            "tokenExtractionStrategy": "NONE"
        });

        self.post_validate(body)
    }

    /// Valida una firma XAdES (XML con firma embebida).
    fn validate_xades(&self, sig: &[u8], sig_name: &str) -> Result<ValidationResult, String> {
        let body = serde_json::json!({
            "signedDocument": remote_document(sig, sig_name),
            "policy": self.policy_field(),
            "tokenExtractionStrategy": "NONE"
        });

        self.post_validate(body)
    }

    /// Valida una firma JAdES (JSON con firma embebida).
    fn validate_jades(&self, sig: &[u8], sig_name: &str) -> Result<ValidationResult, String> {
        let body = serde_json::json!({
            "signedDocument": remote_document(sig, sig_name),
            "policy": self.policy_field(),
            "tokenExtractionStrategy": "NONE"
        });

        self.post_validate(body)
    }

    fn post_validate(&self, body: Value) -> Result<ValidationResult, String> {
        let url = format!("{}/validation/validateSignature", self.base_url);

        let response: Value = ureq::post(&url)
            .set("Content-Type", "application/json")
            .send_json(body)
            .map_err(|e| format!("HTTP error: {e}"))?
            .into_json()
            .map_err(|e| format!("JSON parse error: {e}"))?;

        parse_simple_report(&response)
    }
}

// ---------------------------------------------------------------------------
// Helpers de construcción / parsing
// ---------------------------------------------------------------------------

fn remote_document(bytes: &[u8], name: &str) -> Value {
    serde_json::json!({
        "bytes": STANDARD.encode(bytes),
        "name": name,
        "digestAlgorithm": null
    })
}

fn parse_simple_report(response: &Value) -> Result<ValidationResult, String> {
    // La respuesta del DSS REST usa PascalCase:
    //   { "SimpleReport": { "signatureOrTimestampOrEvidenceRecord": [ { "Signature": { ... } } ] } }
    let sigs = response
        .pointer("/SimpleReport/signatureOrTimestampOrEvidenceRecord")
        .and_then(|v| v.as_array())
        .ok_or("respuesta inesperada: falta SimpleReport.signatureOrTimestampOrEvidenceRecord")?;

    if sigs.is_empty() {
        return Err("DSS no encontró ninguna firma en el documento".to_owned());
    }

    let sig = sigs
        .iter()
        .find_map(|e| e.get("Signature"))
        .ok_or("no Signature entry found in SimpleReport")?;

    let indication = str_field(sig, "Indication").unwrap_or("UNKNOWN");
    let sub_indication = str_field(sig, "SubIndication").map(ToOwned::to_owned);
    let sig_format = str_field(sig, "SignatureFormat").map(ToOwned::to_owned);

    let errors = nested_string_array(sig, "AdESValidationDetails", "Error");
    let warnings = nested_string_array(sig, "AdESValidationDetails", "Warning");

    Ok(ValidationResult {
        indication: indication.to_owned(),
        sub_indication,
        sig_format,
        errors,
        warnings,
    })
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(|f| f.as_str())
        .filter(|s| !s.is_empty())
}

/// Extrae un array `[{ "value": "..." }]` anidado bajo `parent_key -> child_key`.
fn nested_string_array(v: &Value, parent_key: &str, child_key: &str) -> Vec<String> {
    v.get(parent_key)
        .and_then(|p| p.get(child_key))
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    e.get("value")
                        .and_then(|s| s.as_str())
                        .map(ToOwned::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

fn print_result(result: &ValidationResult) {
    if let Some(fmt) = &result.sig_format {
        println!("Formato:       {fmt}");
    }
    println!("Indicación:    {}", result.indication);
    if let Some(sub) = &result.sub_indication {
        println!("Sub-indicación: {sub}");
    }
    for e in &result.errors {
        println!("ERROR:   {e}");
    }
    for w in &result.warnings {
        println!("WARNING: {w}");
    }
}

fn usage(prog: &str) {
    eprintln!("Uso:");
    eprintln!("  {prog} [--no-trust] cades <firma.p7s> [original.txt]");
    eprintln!("  {prog} [--no-trust] pades <documento.pdf>");
    eprintln!("  {prog} [--no-trust] sign-cades-bb [original.txt]");
    eprintln!("  {prog} [--no-trust] sign-cades-ec-bb [original.txt]");
    eprintln!("  {prog} [--no-trust] sign-pades-bb <documento.pdf>");
    eprintln!("  {prog} [--no-trust] sign-cades-t [original.txt]");
    eprintln!("  {prog} [--no-trust] sign-pades-t <documento.pdf>");
    eprintln!(
        "  {prog} [--no-trust] sign-pkcs11-cades-bb <lib.so> <slot> <pin> <label> [original.txt]"
    );
    eprintln!(
        "  {prog} [--no-trust] sign-pkcs11-pades-bb <lib.so> <slot> <pin> <label> <documento.pdf>"
    );
    eprintln!(
        "  {prog} [--no-trust] sign-pkcs11-cades-t  <lib.so> <slot> <pin> <label> [original.txt]"
    );
    eprintln!("  {prog} [--no-trust] sign-xades-bb [original.txt]");
    eprintln!("  {prog} [--no-trust] sign-xades-t [original.txt]");
    eprintln!("  {prog} [--no-trust] sign-jades-bb [original.txt]");
    eprintln!("  {prog} [--no-trust] sign-jades-t [original.txt]");
    eprintln!("  {prog} [--no-trust] sign-(cades|xades|jades)-lt <cert.pem> <clave.pem> <emisor.pem> [original.txt]");
    eprintln!(
        "  {prog} [--no-trust] sign-pades-lt <cert.pem> <clave.pem> <emisor.pem> <documento.pdf>"
    );
    eprintln!();
    eprintln!("  --no-trust  ignora cadena de confianza (para certs de test/autofirmados)");
    eprintln!();
    eprintln!("Los subcomandos sign-* generan la firma en memoria y la envían a DSS.");
    eprintln!(
        "sign-*-lt usa la CA, el OCSP y la TSA locales de test-pki.sh (TSA_URL para otra TSA)."
    );
    eprintln!("sign-pkcs11-* usa un token PKCS#11 (DNIe, HSM, SoftHSM2) para firmar.");
}

/// Carga un firmante RSA (clave PKCS#8) y el certificado de su emisor desde PEM.
///
/// B-LT necesita un certificado con URL OCSP en AIA; `test-pki.sh` genera uno.
fn load_chain(
    cert: &str,
    key: &str,
    issuer: &str,
) -> Result<(SoftSigner, ades::Certificate), Box<dyn std::error::Error>> {
    use rsa::pkcs8::DecodePrivateKey;

    let key = rsa::RsaPrivateKey::from_pkcs8_pem(&fs::read_to_string(key)?)?;
    let signer = SoftSigner::from_parts(key, &read_pem_cert(cert)?, ades::DigestAlgorithm::Sha256)?;
    let issuer = ades::Certificate::from_der(&read_pem_cert(issuer)?)?;
    Ok((signer, issuer))
}

fn read_pem_cert(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let pem = fs::read_to_string(path)?;
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    Ok(STANDARD.decode(body)?)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let prog = args[0].as_str();

    // Parse --no-trust flag (can appear anywhere before the subcommand)
    let no_trust = args.iter().any(|a| a == "--no-trust");
    let positional: Vec<&str> = args[1..]
        .iter()
        .filter(|a| a.as_str() != "--no-trust")
        .map(|a| a.as_str())
        .collect();

    if positional.is_empty() {
        usage(prog);
        process::exit(1);
    }

    if no_trust {
        eprintln!("[aviso] usando política sin validación de cadena de confianza");
    }

    let client = DssClient::new(DSS_BASE_URL, no_trust);

    let result = match positional[0] {
        "cades" => {
            let sig = fs::read(positional[1]).unwrap_or_else(|e| {
                eprintln!("No se puede leer {}: {e}", positional[1]);
                process::exit(1);
            });
            let sig_name = Path::new(positional[1])
                .file_name()
                .unwrap()
                .to_str()
                .unwrap();

            let original = positional.get(2).map(|p| {
                let bytes = fs::read(p).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {p}: {e}");
                    process::exit(1);
                });
                let name = Path::new(p)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned();
                (bytes, name)
            });

            client.validate_cades(
                &sig,
                sig_name,
                original.as_ref().map(|(b, n)| (b.as_slice(), n.as_str())),
            )
        }
        "pades" => {
            let sig = fs::read(positional[1]).unwrap_or_else(|e| {
                eprintln!("No se puede leer {}: {e}", positional[1]);
                process::exit(1);
            });
            let sig_name = Path::new(positional[1])
                .file_name()
                .unwrap()
                .to_str()
                .unwrap();
            client.validate_pades(&sig, sig_name)
        }
        "sign-cades-bb" => {
            let data: Vec<u8> = match positional.get(1) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world cades-bb".to_vec(),
            };

            eprintln!("[sign-cades-bb] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });

            eprintln!("[sign-cades-bb] firmando…");
            let signed = cades::sign(&data, &signer).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-cades-bb] {} bytes — enviando a DSS…", signed.len());

            client.validate_cades(&signed, "signed.p7s", Some((&data, "original.bin")))
        }
        "sign-cades-ec-bb" => {
            let data: Vec<u8> = match positional.get(1) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world cades-ec-bb".to_vec(),
            };

            eprintln!("[sign-cades-ec-bb] generando clave EC P-256…");
            let signer = SoftSigner::generate_ec().unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });

            eprintln!("[sign-cades-ec-bb] firmando…");
            let signed = cades::sign(&data, &signer).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!(
                "[sign-cades-ec-bb] {} bytes — enviando a DSS…",
                signed.len()
            );

            client.validate_cades(&signed, "signed.p7s", Some((&data, "original.bin")))
        }
        "sign-pades-bb" => {
            if positional.len() < 2 {
                eprintln!("sign-pades-bb requiere un fichero PDF");
                usage(prog);
                process::exit(1);
            }
            let pdf = fs::read(positional[1]).unwrap_or_else(|e| {
                eprintln!("No se puede leer {}: {e}", positional[1]);
                process::exit(1);
            });

            eprintln!("[sign-pades-bb] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });

            eprintln!("[sign-pades-bb] firmando…");
            let signed = pades::sign(&pdf, &signer).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-pades-bb] {} bytes — enviando a DSS…", signed.len());

            client.validate_pades(&signed, "signed.pdf")
        }
        "sign-cades-t" => {
            let data: Vec<u8> = match positional.get(1) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world cades-t".to_vec(),
            };

            eprintln!("[sign-cades-t] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });
            let tsa = TspClient::new(FREETSA_URL);

            eprintln!("[sign-cades-t] firmando + timestamp FreeTSA…");
            let signed = cades::sign_t(&data, &signer, &tsa).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-cades-t] {} bytes — enviando a DSS…", signed.len());

            client.validate_cades(&signed, "signed.p7s", Some((&data, "original.bin")))
        }
        "sign-pades-t" => {
            if positional.len() < 2 {
                eprintln!("sign-pades-t requiere un fichero PDF");
                usage(prog);
                process::exit(1);
            }
            let pdf = fs::read(positional[1]).unwrap_or_else(|e| {
                eprintln!("No se puede leer {}: {e}", positional[1]);
                process::exit(1);
            });

            eprintln!("[sign-pades-t] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });
            let tsa = TspClient::new(FREETSA_URL);

            eprintln!("[sign-pades-t] firmando + timestamp FreeTSA…");
            let signed = pades::sign_t(&pdf, &signer, &tsa).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-pades-t] {} bytes — enviando a DSS…", signed.len());

            client.validate_pades(&signed, "signed.pdf")
        }
        "sign-pkcs11-cades-bb" => {
            if positional.len() < 5 {
                eprintln!(
                    "sign-pkcs11-cades-bb requiere: <lib.so> <slot> <pin> <label> [original.txt]"
                );
                usage(prog);
                process::exit(1);
            }
            let lib_path = positional[1];
            let slot: u64 = positional[2].parse().unwrap_or_else(|_| {
                eprintln!("slot debe ser un número entero");
                process::exit(1);
            });
            let pin = positional[3];
            let label = positional[4];

            let data: Vec<u8> = match positional.get(5) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world pkcs11-cades-bb".to_vec(),
            };

            eprintln!("[sign-pkcs11-cades-bb] conectando a token PKCS#11…");
            let signer = Pkcs11Signer::new(lib_path, slot, pin, Some(label)).unwrap_or_else(|e| {
                eprintln!("Error abriendo token PKCS#11: {e}");
                process::exit(1);
            });

            eprintln!("[sign-pkcs11-cades-bb] firmando…");
            let signed = cades::sign(&data, &signer).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!(
                "[sign-pkcs11-cades-bb] {} bytes — enviando a DSS…",
                signed.len()
            );

            client.validate_cades(&signed, "signed.p7s", Some((&data, "original.bin")))
        }
        "sign-pkcs11-pades-bb" => {
            if positional.len() < 6 {
                eprintln!(
                    "sign-pkcs11-pades-bb requiere: <lib.so> <slot> <pin> <label> <documento.pdf>"
                );
                usage(prog);
                process::exit(1);
            }
            let lib_path = positional[1];
            let slot: u64 = positional[2].parse().unwrap_or_else(|_| {
                eprintln!("slot debe ser un número entero");
                process::exit(1);
            });
            let pin = positional[3];
            let label = positional[4];

            let pdf = fs::read(positional[5]).unwrap_or_else(|e| {
                eprintln!("No se puede leer {}: {e}", positional[5]);
                process::exit(1);
            });

            eprintln!("[sign-pkcs11-pades-bb] conectando a token PKCS#11…");
            let signer = Pkcs11Signer::new(lib_path, slot, pin, Some(label)).unwrap_or_else(|e| {
                eprintln!("Error abriendo token PKCS#11: {e}");
                process::exit(1);
            });

            eprintln!("[sign-pkcs11-pades-bb] firmando…");
            let signed = pades::sign(&pdf, &signer).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!(
                "[sign-pkcs11-pades-bb] {} bytes — enviando a DSS…",
                signed.len()
            );

            client.validate_pades(&signed, "signed.pdf")
        }
        "sign-pkcs11-cades-t" => {
            if positional.len() < 5 {
                eprintln!(
                    "sign-pkcs11-cades-t requiere: <lib.so> <slot> <pin> <label> [original.txt]"
                );
                usage(prog);
                process::exit(1);
            }
            let lib_path = positional[1];
            let slot: u64 = positional[2].parse().unwrap_or_else(|_| {
                eprintln!("slot debe ser un número entero");
                process::exit(1);
            });
            let pin = positional[3];
            let label = positional[4];

            let data: Vec<u8> = match positional.get(5) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world pkcs11-cades-t".to_vec(),
            };

            eprintln!("[sign-pkcs11-cades-t] conectando a token PKCS#11…");
            let signer = Pkcs11Signer::new(lib_path, slot, pin, Some(label)).unwrap_or_else(|e| {
                eprintln!("Error abriendo token PKCS#11: {e}");
                process::exit(1);
            });
            let tsa = TspClient::new(FREETSA_URL);

            eprintln!("[sign-pkcs11-cades-t] firmando + timestamp FreeTSA…");
            let signed = cades::sign_t(&data, &signer, &tsa).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!(
                "[sign-pkcs11-cades-t] {} bytes — enviando a DSS…",
                signed.len()
            );

            client.validate_cades(&signed, "signed.p7s", Some((&data, "original.bin")))
        }
        "sign-xades-bb" => {
            let data: Vec<u8> = match positional.get(1) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world xades-bb".to_vec(),
            };

            eprintln!("[sign-xades-bb] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });

            eprintln!("[sign-xades-bb] firmando…");
            let signed = xades::sign(&data, &signer).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-xades-bb] {} bytes — enviando a DSS…", signed.len());

            client.validate_xades(&signed, "signed.xml")
        }
        "sign-xades-t" => {
            let data: Vec<u8> = match positional.get(1) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world xades-t".to_vec(),
            };

            eprintln!("[sign-xades-t] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });
            let tsa = TspClient::new(FREETSA_URL);

            eprintln!("[sign-xades-t] firmando + timestamp FreeTSA…");
            let signed = xades::sign_t(&data, &signer, &tsa).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-xades-t] {} bytes — enviando a DSS…", signed.len());

            client.validate_xades(&signed, "signed.xml")
        }
        "sign-jades-bb" => {
            let data: Vec<u8> = match positional.get(1) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world jades-bb".to_vec(),
            };

            eprintln!("[sign-jades-bb] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });

            eprintln!("[sign-jades-bb] firmando…");
            let signed = jades::sign(&data, &signer).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-jades-bb] {} bytes — enviando a DSS…", signed.len());

            client.validate_jades(&signed, "signed.json")
        }
        "sign-jades-t" => {
            let data: Vec<u8> = match positional.get(1) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None => b"hello world jades-t".to_vec(),
            };

            eprintln!("[sign-jades-t] generando clave RSA 2048…");
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });
            let tsa = TspClient::new(FREETSA_URL);

            eprintln!("[sign-jades-t] firmando + timestamp FreeTSA…");
            let signed = jades::sign_t(&data, &signer, &tsa).unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[sign-jades-t] {} bytes — enviando a DSS…", signed.len());

            client.validate_jades(&signed, "signed.json")
        }
        cmd @ ("sign-cades-lt" | "sign-pades-lt" | "sign-xades-lt" | "sign-jades-lt") => {
            let (signer, issuer) = match positional.get(1..4) {
                Some([cert, key, issuer]) => load_chain(cert, key, issuer).unwrap_or_else(|e| {
                    eprintln!("Error cargando certificados: {e}");
                    process::exit(1);
                }),
                _ => {
                    usage(prog);
                    process::exit(1);
                }
            };
            let data = match positional.get(4) {
                Some(path) => fs::read(path).unwrap_or_else(|e| {
                    eprintln!("No se puede leer {path}: {e}");
                    process::exit(1);
                }),
                None if cmd == "sign-pades-lt" => {
                    eprintln!("sign-pades-lt requiere un fichero PDF");
                    process::exit(1);
                }
                None => b"hello world b-lt".to_vec(),
            };
            // FreeTSA no sirve para B-LT (ver test-pki.sh)
            let tsa_url = env::var("TSA_URL").unwrap_or_else(|_| LOCAL_TSA_URL.to_owned());
            let tsa = TspClient::new(&tsa_url);
            let ocsp = ades::ocsp::OcspClient::new();

            eprintln!("[{cmd}] firmando + timestamp + OCSP…");
            let signed = match cmd {
                "sign-cades-lt" => cades::sign_lt(&data, &signer, &issuer, &tsa, &ocsp),
                "sign-pades-lt" => pades::sign_lt(&data, &signer, &issuer, &tsa, &ocsp),
                "sign-xades-lt" => xades::sign_lt(&data, &signer, &issuer, &tsa, &ocsp),
                _ => jades::sign_lt(&data, &signer, &issuer, &tsa, &ocsp),
            }
            .unwrap_or_else(|e| {
                eprintln!("Error firmando: {e}");
                process::exit(1);
            });
            eprintln!("[{cmd}] {} bytes — enviando a DSS…", signed.len());

            match cmd {
                "sign-cades-lt" => {
                    client.validate_cades(&signed, "signed.p7s", Some((&data, "original.bin")))
                }
                "sign-pades-lt" => client.validate_pades(&signed, "signed.pdf"),
                "sign-xades-lt" => client.validate_xades(&signed, "signed.xml"),
                _ => client.validate_jades(&signed, "signed.json"),
            }
        }
        "debug-jades-reference" => {
            // Obtiene una firma JAdES-BASELINE-B de referencia desde la API de DSS
            // para comparar el formato con nuestra implementación.
            let data = b"hello world jades reference";
            let signer = SoftSigner::generate(2048).unwrap_or_else(|e| {
                eprintln!("Error generando clave: {e}");
                process::exit(1);
            });

            let cert_b64 = STANDARD.encode(signer.certificate().to_der());
            let data_b64 = STANDARD.encode(data);

            // Paso 1: getDataToSign
            let params = serde_json::json!({
                "signatureLevel": "JAdES_BASELINE_B",
                "signaturePackaging": "ENVELOPING",
                "encryptionAlgorithm": "RSA",
                "digestAlgorithm": "SHA256",
                "jwsSerializationType": "JSON_SERIALIZATION",
                "signingCertificate": {"encodedCertificate": cert_b64},
                "certificateChain": [],
                "generateTBSWithoutCertificate": false
            });
            let body = serde_json::json!({
                "toSignDocument": {"bytes": data_b64, "name": "test.txt", "digestAlgorithm": null},
                "parameters": params
            });

            let gds_url = format!("{DSS_BASE_URL}/signature/one-document/getDataToSign");
            let gds_raw = ureq::post(&gds_url)
                .set("Content-Type", "application/json")
                .send_json(body.clone());
            let gds_resp: Value = match gds_raw {
                Ok(r) => r.into_json().unwrap_or_else(|e| {
                    eprintln!("getDataToSign parse error: {e}");
                    process::exit(1);
                }),
                Err(ureq::Error::Status(code, r)) => {
                    let body = r.into_string().unwrap_or_default();
                    eprintln!("getDataToSign HTTP {code}: {body}");
                    process::exit(1);
                }
                Err(e) => {
                    eprintln!("getDataToSign error: {e}");
                    process::exit(1);
                }
            };

            let tbs_b64 = gds_resp["bytes"].as_str().unwrap_or_else(|| {
                eprintln!("No bytes in getDataToSign response: {gds_resp}");
                process::exit(1);
            });
            let tbs = STANDARD.decode(tbs_b64).expect("base64 decode failed");
            eprintln!(
                "[debug-jades] TBS ({} bytes): {}",
                tbs.len(),
                String::from_utf8_lossy(&tbs)
            );

            // Paso 2: firmar localmente
            use sha2::Digest as _;
            let digest = sha2::Sha256::digest(&tbs);
            let sig_bytes = signer.sign_digest(&digest).expect("sign failed");
            let sig_b64 = STANDARD.encode(&sig_bytes);

            // Paso 3: signDocument
            let sign_body = serde_json::json!({
                "toSignDocument": {"bytes": data_b64, "name": "test.txt", "digestAlgorithm": null},
                "parameters": params,
                "signatureValue": {"algorithm": "RSA_SHA256", "value": sig_b64}
            });
            let sd_url = format!("{DSS_BASE_URL}/signature/one-document/signDocument");
            let sd_resp: Value = ureq::post(&sd_url)
                .set("Content-Type", "application/json")
                .send_json(sign_body)
                .unwrap_or_else(|e| {
                    eprintln!("signDocument error: {e}");
                    process::exit(1);
                })
                .into_json()
                .unwrap_or_else(|e| {
                    eprintln!("signDocument parse error: {e}");
                    process::exit(1);
                });

            let doc_b64 = sd_resp["bytes"].as_str().unwrap_or_else(|| {
                eprintln!("No bytes in signDocument response: {sd_resp}");
                process::exit(1);
            });
            let doc_bytes = STANDARD.decode(doc_b64).expect("base64 decode failed");
            eprintln!("[debug-jades] signed doc ({} bytes):", doc_bytes.len());
            eprintln!("{}", String::from_utf8_lossy(&doc_bytes));

            // Guardar para inspección
            let tmp = std::env::temp_dir();
            std::fs::write(tmp.join("jades_reference.json"), &doc_bytes).expect("write failed");
            eprintln!(
                "[debug-jades] guardado en {}",
                tmp.join("jades_reference.json").display()
            );

            client.validate_jades(&doc_bytes, "signed.json")
        }
        cmd => {
            eprintln!("Comando desconocido: '{cmd}'");
            usage(prog);
            process::exit(1);
        }
    };

    match result {
        Ok(r) => {
            print_result(&r);
            if r.indication == "TOTAL_PASSED" || r.indication == "PASSED" {
                println!("\nOK — DSS validó la firma correctamente.");
            } else {
                eprintln!("\nFALL — DSS rechazó la firma.");
                process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            process::exit(1);
        }
    }
}
