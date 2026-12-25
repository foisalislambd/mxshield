//! Bounded ZIP and OOXML (.docx, .xlsx, .xlsm, .docm, .pptx) security inspector
//! with zip-bomb decompression ratio/byte capping and recursive nested archive depth capping.

use std::io::{Cursor, Read};
use std::path::Path;

use crate::inspect::magic::{file_extension, has_double_extension, is_dangerous_extension};
use crate::inspect::ole2::{inspect_ole2, Ole2Findings};

const MAX_XML_INSPECT_BYTES: u64 = 512 * 1024;
const MAX_VBA_BIN_BYTES: u64 = 4 * 1024 * 1024;
const MAX_NESTED_ZIP_BYTES: u64 = 8 * 1024 * 1024;
/// Default maximum nested archive recursion depth.
pub const DEFAULT_MAX_ARCHIVE_DEPTH: usize = 3;

const DDE_PATTERNS: &[&str] = &[
    "ddeauto",
    "dde ",
    "cmd|",
    "powershell",
    "wscript.shell",
    "=hyperlink(",
];

/// Findings from ZIP / OOXML (.docx, .xlsx, .xlsm, .docm, .pptx) inspection.
#[derive(Debug, Clone, Default)]
pub struct ArchiveFindings {
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub has_vba_macro: bool,
    pub vba_entries: Vec<String>,
    pub dangerous_entries: Vec<String>,
    pub has_external_template: bool,
    pub has_dde_injection: bool,
    pub dde_entries: Vec<String>,
    pub has_encrypted_entry: bool,
    pub zip_bomb_suspected: bool,
    pub nested_depth_exceeded: bool,
    pub ole2_macro_details: Option<Ole2Findings>,
}

/// Inspect a ZIP or OOXML archive buffer for macros, DDE injection, dangerous payloads,
/// external XML relationships, encryption, nested archives, and zip bombs.
pub fn inspect_zip_or_ooxml(
    data: &[u8],
    max_entries: usize,
    max_ratio: f64,
    max_uncompressed_bytes: u64,
) -> Option<ArchiveFindings> {
    inspect_zip_or_ooxml_with_depth(
        data,
        max_entries,
        max_ratio,
        max_uncompressed_bytes,
        DEFAULT_MAX_ARCHIVE_DEPTH,
    )
}

/// Inspect a ZIP or OOXML archive buffer with an explicit nested recursion depth cap.
pub fn inspect_zip_or_ooxml_with_depth(
    data: &[u8],
    max_entries: usize,
    max_ratio: f64,
    max_uncompressed_bytes: u64,
    max_depth: usize,
) -> Option<ArchiveFindings> {
    let mut budget_remaining = max_uncompressed_bytes;
    inspect_zip_recursive(
        data,
        max_entries,
        max_ratio,
        max_uncompressed_bytes,
        &mut budget_remaining,
        0,
        max_depth,
    )
}

fn read_bounded_bytes(
    reader: impl Read,
    per_file_cap: u64,
    compressed_size: u64,
    max_ratio: f64,
    budget_remaining: &mut u64,
    zip_bomb_suspected: &mut bool,
) -> Option<Vec<u8>> {
    let allowed = per_file_cap.min(*budget_remaining);
    let mut buf = Vec::new();
    // Read up to allowed + 1 bytes so we can detect overflow past the budget.
    if reader
        .take(allowed.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return None;
    }
    let read_len = buf.len() as u64;
    if read_len > allowed {
        *zip_bomb_suspected = true;
        *budget_remaining = 0;
        return None;
    }
    *budget_remaining = budget_remaining.saturating_sub(read_len);
    if read_len > 0 && (read_len as f64) / (compressed_size.max(1) as f64) > max_ratio {
        *zip_bomb_suspected = true;
        return None;
    }
    Some(buf)
}

fn inspect_zip_recursive(
    data: &[u8],
    max_entries: usize,
    max_ratio: f64,
    max_uncompressed_bytes: u64,
    budget_remaining: &mut u64,
    depth: usize,
    max_depth: usize,
) -> Option<ArchiveFindings> {
    let cursor = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor).ok()?;
    let mut findings = ArchiveFindings {
        entry_count: archive.len(),
        ..ArchiveFindings::default()
    };

    if archive.len() > max_entries {
        findings.zip_bomb_suspected = true;
    }

    let limit = archive.len().min(max_entries);
    for i in 0..limit {
        if findings.zip_bomb_suspected {
            // Stop extracting immediately once a zip bomb is detected to keep CPU/RAM bounded.
            break;
        }

        let Ok(file) = archive.by_index(i) else {
            findings.has_encrypted_entry = true;
            continue;
        };

        let name = file
            .name()
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();

        if file.encrypted() {
            findings.has_encrypted_entry = true;
        }

        let compressed_u64 = file.compressed_size().max(1);
        let compressed = compressed_u64 as f64;
        let uncompressed = file.size();
        findings.total_uncompressed_bytes = findings
            .total_uncompressed_bytes
            .saturating_add(uncompressed);

        if (uncompressed as f64) / compressed > max_ratio
            || findings.total_uncompressed_bytes > max_uncompressed_bytes
        {
            findings.zip_bomb_suspected = true;
            break;
        }

        let ext_is = |target: &str| {
            Path::new(&name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case(target))
        };
        if lower.ends_with("vbaproject.bin") || lower.contains("/vba/") || ext_is("vba") {
            findings.has_vba_macro = true;
            findings.vba_entries.push(name.clone());
            if let Some(buf) = read_bounded_bytes(
                file,
                MAX_VBA_BIN_BYTES,
                compressed_u64,
                max_ratio,
                budget_remaining,
                &mut findings.zip_bomb_suspected,
            ) {
                let ole = inspect_ole2(&buf);
                if ole.is_ole2 {
                    findings.ole2_macro_details = Some(ole);
                }
            }
            continue;
        }

        if let Some(ext) = file_extension(&name) {
            if is_dangerous_extension(&ext) || has_double_extension(&name) {
                findings.dangerous_entries.push(name.clone());
            }
        }

        // Bounded recursion into nested ZIP / OOXML archives
        if ext_is("zip") || ext_is("docx") || ext_is("docm") || ext_is("xlsx") || ext_is("xlsm") {
            if depth >= max_depth {
                findings.nested_depth_exceeded = true;
                continue;
            }
            if let Some(nested_buf) = read_bounded_bytes(
                file,
                MAX_NESTED_ZIP_BYTES,
                compressed_u64,
                max_ratio,
                budget_remaining,
                &mut findings.zip_bomb_suspected,
            ) {
                if let Some(sub) = inspect_zip_recursive(
                    &nested_buf,
                    max_entries,
                    max_ratio,
                    max_uncompressed_bytes,
                    budget_remaining,
                    depth + 1,
                    max_depth,
                ) {
                    findings.has_vba_macro |= sub.has_vba_macro;
                    findings.vba_entries.extend(sub.vba_entries);
                    findings.dangerous_entries.extend(sub.dangerous_entries);
                    findings.has_external_template |= sub.has_external_template;
                    findings.has_dde_injection |= sub.has_dde_injection;
                    findings.dde_entries.extend(sub.dde_entries);
                    findings.has_encrypted_entry |= sub.has_encrypted_entry;
                    findings.zip_bomb_suspected |= sub.zip_bomb_suspected;
                    findings.nested_depth_exceeded |= sub.nested_depth_exceeded;
                    if findings.ole2_macro_details.is_none() {
                        findings.ole2_macro_details = sub.ole2_macro_details;
                    }
                }
            }
            continue;
        }

        if ext_is("rels") {
            if let Some(buf) = read_bounded_bytes(
                file,
                MAX_XML_INSPECT_BYTES,
                compressed_u64,
                max_ratio,
                budget_remaining,
                &mut findings.zip_bomb_suspected,
            ) {
                let xml = String::from_utf8_lossy(&buf);
                if xml.contains("TargetMode=\"External\"") {
                    findings.has_external_template = true;
                }
            }
            continue;
        }

        if ext_is("xml")
            && (lower.contains("word/document")
                || lower.contains("xl/worksheets/")
                || lower.contains("xl/sharedstrings")
                || lower.contains("xl/externallinks/"))
        {
            if let Some(buf) = read_bounded_bytes(
                file,
                MAX_XML_INSPECT_BYTES,
                compressed_u64,
                max_ratio,
                budget_remaining,
                &mut findings.zip_bomb_suspected,
            ) {
                let xml_lower = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                if DDE_PATTERNS.iter().any(|p| xml_lower.contains(p)) {
                    findings.has_dde_injection = true;
                    findings.dde_entries.push(name.clone());
                }
            }
        }
    }

    Some(findings)
}
