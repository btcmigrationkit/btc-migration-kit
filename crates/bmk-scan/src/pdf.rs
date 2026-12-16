//! The report as a PDF: the same facts as the JSON report,
//! for a reader who does not read JSON. Deterministic: the same report gives the same bytes, on
//! any machine. No date, no document id, no compression, no embedded font (Helvetica and Courier,
//! two of the fourteen standard fonts), objects in a fixed order, cross-reference offsets
//! computed. Text outside printable ASCII is written as `?`.
//!
//! The PDF is built from the report's JSON value, after checking that its `digest` is the SHA-256
//! of its canonical form: a report changed after the scan without its digest being computed again
//! (a slip of an editor, a damaged copy) is refused. The digest is not a signature: anyone who
//! changes a report can compute its digest again, and the PDF of that report is then made. The
//! digest is printed on the first page, so that the PDF can be matched with the report it shows.

use serde_json::Value;

use crate::canonical::report_digest;

/// Lines per page (A4, 10-point lines between the margins).
const LINES_PER_PAGE: usize = 70;
/// Characters per line in the monospaced body.
const COLUMNS: usize = 92;
/// The indent of the lines a long line wraps onto.
const WRAP_INDENT: &str = "    ";
/// The format the PDF is made from.
const REPORT_FORMAT: &str = "exposure-report/1";
/// The fixed objects, numbered from 1: the catalog, the page tree, then the two fonts. Each page then
/// takes two objects: the page and its content.
const FIRST_PAGE_OBJECT: usize = 5;
/// An A4 page in points (595 x 842).
const MEDIA_BOX: &str = "[0 0 595 842]";

/// Why a report cannot be turned into a PDF.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PdfError(pub String);

impl core::fmt::Display for PdfError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for PdfError {}

/// A JSON value as the PDF writes it: a string as it is, null as `-`, anything else as JSON.
fn text(value: &Value) -> String {
    match value {
        Value::String(string) => string.clone(),
        Value::Null => "-".to_string(),
        other => other.to_string(),
    }
}

/// Printable ASCII only, PDF string escapes applied.
fn escape(line: &str) -> String {
    let mut escaped = String::with_capacity(line.len());
    for character in line.chars() {
        match character {
            '(' | ')' | '\\' => {
                escaped.push('\\');
                escaped.push(character);
            }
            ' '..='~' => escaped.push(character),
            _ => escaped.push('?'),
        }
    }
    escaped
}

/// Splits a long line at spaces, or hard at `COLUMNS` when a word is longer.
fn wrap(line: &str, indent: &str) -> Vec<String> {
    let widest_word = COLUMNS - indent.len();
    let mut wrapped = Vec::new();
    let mut current = String::new();
    for word in line.split(' ') {
        let mut word = word.to_string();
        while word.chars().count() > widest_word {
            let head: String = word.chars().take(widest_word).collect();
            word = word.chars().skip(widest_word).collect();
            if !current.is_empty() {
                wrapped.push(std::mem::take(&mut current));
            }
            wrapped.push(format!("{indent}{head}"));
        }
        let separator_width = usize::from(!current.is_empty());
        if current.chars().count() + separator_width + word.chars().count() > COLUMNS {
            wrapped.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
            current.push_str(&word);
        } else if wrapped.is_empty() {
            current = word;
        } else {
            current = format!("{indent}{word}");
        }
    }
    if !current.is_empty() || wrapped.is_empty() {
        wrapped.push(current);
    }
    wrapped
}

/// The member at `path` of `report`, or null.
fn member<'a>(report: &'a Value, path: &[&str]) -> &'a Value {
    let mut value = report;
    for name in path {
        value = &value[*name];
    }
    value
}

/// The header lines: tool, digest, network, tip, facts and their provenance.
fn header_lines(report: &Value) -> Vec<String> {
    let mut lines = vec![
        format!(
            "{} {}, BIP 362 {}",
            text(member(report, &["tool", "name"])),
            text(member(report, &["tool", "version"])),
            text(member(report, &["standard", "bip362"]))
        ),
        format!("Report digest: {}", text(member(report, &["digest"]))),
        format!(
            "Network: {}. Facts read at height {} ({}), history {}.",
            text(member(report, &["network"])),
            text(member(report, &["facts", "tip", "height"])),
            text(member(report, &["facts", "tip", "hash"])),
            text(member(report, &["facts", "history"]))
        ),
        format!("Facts file SHA-256: {}", text(member(report, &["facts", "sha256"]))),
    ];
    let provenance = member(report, &["facts", "provenance"]);
    if !provenance.is_null() {
        let remote = if provenance["remote"] == Value::Bool(true) { ", on another machine" } else { "" };
        lines.push(format!(
            "Facts from: {} mode, {} {}{remote}; {} script(s) asked, {} Merkle proof(s) checked.",
            text(&provenance["mode"]),
            text(&provenance["server_kind"]),
            text(&provenance["server"]),
            text(&provenance["scripts_asked"]),
            text(&provenance["merkle_proofs_checked"])
        ));
    }
    lines
}

/// The totals per level, then in all.
fn totals_lines(report: &Value) -> Vec<String> {
    let mut lines = vec!["Totals per level (outputs, satoshis, action):".to_string()];
    if let Some(by_level) = member(report, &["summary", "by_level"]).as_object() {
        for (level, totals) in by_level {
            lines.push(format!(
                "  {level:<17} {:>8} {:>20}  {}",
                text(&totals["outputs"]),
                text(&totals["value_sats"]),
                text(&totals["action"])
            ));
        }
    }
    lines.push(format!(
        "  {:<17} {:>8} {:>20}",
        "TOTAL",
        text(member(report, &["summary", "total", "outputs"])),
        text(member(report, &["summary", "total", "value_sats"]))
    ));
    lines
}

/// The members of an evidence entry the PDF names, in this order.
const EVIDENCE_MEMBERS: [&str; 6] = ["via", "txid", "height", "count", "table", "tip_height"];

/// The lines of one output: outpoint and value, type, level and action, address, evidence and
/// attributes.
fn output_lines(output: &Value) -> Vec<String> {
    let mut lines = vec![
        format!("{}  {} sats", text(&output["outpoint"]), text(&output["value_sats"])),
        format!("  {}  {}  {}", text(&output["script_type"]), text(&output["level"]), text(&output["action"])),
    ];
    let address = &output["address"];
    if !address.is_null() {
        lines.push(format!("  address {}", text(address)));
    }
    for evidence in output["evidence"].as_array().into_iter().flatten() {
        let mut parts = vec![text(&evidence["rule"])];
        for name in EVIDENCE_MEMBERS {
            let value = &evidence[name];
            if !value.is_null() {
                parts.push(format!("{name} {}", text(value)));
            }
        }
        lines.push(format!("  evidence: {}", parts.join(", ")));
    }
    for attribute in output["attributes"].as_array().into_iter().flatten() {
        let via = match attribute.get("via") {
            Some(via) => text(via),
            None => String::new(),
        };
        lines.push(format!("  attribute: {} {via}", text(&attribute["kind"])));
    }
    lines
}

/// The body lines of the report.
fn lines_of(report: &Value) -> Result<Vec<String>, PdfError> {
    if report.get("format").and_then(Value::as_str) != Some(REPORT_FORMAT) {
        return Err(PdfError(format!("not an {REPORT_FORMAT} document")));
    }
    let mut paragraphs = header_lines(report);
    paragraphs.push(String::new());
    paragraphs.push(text(member(report, &["notice"])));
    paragraphs.push(String::new());
    paragraphs.extend(totals_lines(report));
    paragraphs.push(String::new());
    paragraphs.push("Outputs:".to_string());
    for output in member(report, &["outputs"]).as_array().into_iter().flatten() {
        paragraphs.extend(output_lines(output));
    }
    let warnings = member(report, &["warnings"]).as_array().filter(|warnings| !warnings.is_empty());
    if let Some(warnings) = warnings {
        paragraphs.push(String::new());
        paragraphs.push("Warnings:".to_string());
        for warning in warnings {
            paragraphs.push(format!("- {}", text(warning)));
        }
    }
    let mut lines = Vec::new();
    for paragraph in &paragraphs {
        lines.extend(wrap(paragraph, WRAP_INDENT));
    }
    Ok(lines)
}

/// The content stream of one page.
fn page_content(page: &[String], page_number: usize, page_count: usize) -> String {
    let mut operators = vec![
        format!("BT /F1 12 Tf 50 800 Td (Exposure report, page {page_number} of {page_count}) Tj ET"),
        "BT /F2 8 Tf 10 TL 50 780 Td".to_string(),
    ];
    for line in page {
        operators.push(format!("({}) Tj T*", escape(line)));
    }
    operators.push("ET".to_string());
    let mut content = operators.join("\n");
    content.push('\n');
    content
}

/// The PDF of a report given as its JSON value. Refuses a value whose digest does not match.
///
/// # Errors
///
/// [`PdfError`] when the report's `digest` is not the SHA-256 of its canonical form, or when it is
/// not an `exposure-report/1` document.
pub fn report_pdf(report: &Value) -> Result<Vec<u8>, PdfError> {
    let stated_digest = report.get("digest").and_then(Value::as_str);
    if stated_digest != Some(report_digest(report).as_str()) {
        return Err(PdfError(
            "the report's digest is not the SHA-256 of its content: it was changed after the scan; refused".to_string(),
        ));
    }
    let lines = lines_of(report)?;
    let pages: Vec<&[String]> = lines.chunks(LINES_PER_PAGE).collect();
    let page_count = pages.len();
    let mut objects: Vec<String> = Vec::new();
    objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
    let kids: Vec<String> =
        (0..page_count).map(|page_index| format!("{} 0 R", FIRST_PAGE_OBJECT + 2 * page_index)).collect();
    objects.push(format!("<< /Type /Pages /Kids [{}] /Count {page_count} >>", kids.join(" ")));
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_string());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".to_string());
    for (page_index, page) in pages.iter().enumerate() {
        let content = page_content(page, page_index + 1, page_count);
        let content_object = FIRST_PAGE_OBJECT + 2 * page_index + 1;
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox {MEDIA_BOX} /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_object} 0 R >>"
        ));
        objects.push(format!("<< /Length {} >>\nstream\n{content}endstream", content.len()));
    }
    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (object_index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        let object = format!("{} 0 obj\n{body}\nendobj\n", object_index + 1);
        pdf.push_str(&object);
    }
    let xref_offset = pdf.len();
    let entry_count = objects.len() + 1;
    let mut cross_reference = vec![format!("xref\n0 {entry_count}"), "0000000000 65535 f ".to_string()];
    for offset in &offsets {
        cross_reference.push(format!("{offset:010} 00000 n "));
    }
    cross_reference.push(format!("trailer\n<< /Size {entry_count} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"));
    pdf.push_str(&cross_reference.join("\n"));
    Ok(pdf.into_bytes())
}
