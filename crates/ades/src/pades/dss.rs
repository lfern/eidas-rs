//! Document Security Store (ETSI EN 319 142-1 §5.4.2).

use lopdf::{Document, Object};

use super::sign::{updated_catalog_obj_bytes, write_xref_sections};
use crate::error::AdesError;

/// Appends an incremental update with a `/DSS` dictionary holding `certs`
/// (DER) and `ocsp_responses` (complete DER `OCSPResponse`s).
///
/// The signed bytes are left untouched, so the existing signature stays valid.
pub(super) fn append_dss(
    mut pdf: Vec<u8>,
    certs: &[&[u8]],
    ocsp_responses: &[Vec<u8>],
) -> Result<Vec<u8>, AdesError> {
    let pdf_err = |e: lopdf::Error| AdesError::Signer(Box::new(e));

    let doc = Document::load_mem(&pdf).map_err(pdf_err)?;
    let catalog_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(pdf_err)?;
    let catalog = doc.get_dictionary(catalog_id).map_err(pdf_err)?;

    let mut next_id = doc.max_id + 1;
    let mut xref_entries: Vec<(u32, usize)> = Vec::new();
    pdf.push(b'\n');

    let mut cert_refs = String::new();
    for cert in certs {
        xref_entries.push((next_id, pdf.len()));
        write_stream_obj(&mut pdf, next_id, cert);
        cert_refs.push_str(&format!("{next_id} 0 R "));
        next_id += 1;
    }

    let mut ocsp_refs = String::new();
    for response in ocsp_responses {
        xref_entries.push((next_id, pdf.len()));
        write_stream_obj(&mut pdf, next_id, response);
        ocsp_refs.push_str(&format!("{next_id} 0 R "));
        next_id += 1;
    }

    let dss_id = next_id;
    xref_entries.push((dss_id, pdf.len()));
    pdf.extend_from_slice(
        format!(
            "{dss_id} 0 obj\n<<\n/Type /DSS\n/Certs [{cert_refs}]\n/OCSPs [{ocsp_refs}]\n>>\nendobj\n"
        )
        .as_bytes(),
    );

    xref_entries.push((catalog_id.0, pdf.len()));
    pdf.extend_from_slice(&updated_catalog_obj_bytes(
        catalog_id, catalog, "DSS", dss_id,
    ));

    xref_entries.sort_by_key(|&(id, _)| id);
    let xref_start = pdf.len();
    pdf.extend_from_slice(b"xref\n");
    write_xref_sections(&mut pdf, &xref_entries);
    pdf.extend_from_slice(
        format!(
            "trailer\n<<\n/Size {}\n/Root {} 0 R\n/Prev {}\n>>\nstartxref\n{xref_start}\n%%EOF\n",
            dss_id + 1,
            catalog_id.0,
            doc.xref_start,
        )
        .as_bytes(),
    );
    Ok(pdf)
}

fn write_stream_obj(out: &mut Vec<u8>, id: u32, data: &[u8]) {
    out.extend_from_slice(format!("{id} 0 obj\n<< /Length {} >>\nstream\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\nendstream\nendobj\n");
}
