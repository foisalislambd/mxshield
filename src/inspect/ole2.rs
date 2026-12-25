//! Real OLE2 Compound File Binary Format (CFBF) parser for legacy Microsoft Office
//! (.doc, .xls, .ppt) files and embedded vbaProject.bin storages.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// OLE2 Compound File Binary Format magic header (D0 CF 11 E0 A1 B1 1A E1).
pub const OLE2_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;
const MAX_FAT_SECTORS: usize = 256;
const MAX_DIR_SECTORS: usize = 512;
const MAX_STREAM_READ_BYTES: usize = 4 * 1024 * 1024;

/// A single parsed CFBF directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ole2DirEntry {
    pub name: String,
    pub entry_type: u8,
    pub start_sector: u32,
    pub stream_size: u32,
}

/// Findings from OLE2 CFBF inspection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ole2Findings {
    pub is_ole2: bool,
    pub sector_size: usize,
    pub directory_entries: Vec<String>,
    pub has_vba_macro: bool,
    pub suspicious_keywords: Vec<String>,
}

const VBA_DIR_MARKERS: &[&str] = &[
    "macros",
    "vba",
    "_vba_project",
    "_vba_project_cur",
    "autoopen",
    "autoexec",
    "document_open",
    "workbook_open",
];

const SUSPICIOUS_VBA_KEYWORDS: &[&str] = &[
    "autoopen",
    "autoexec",
    "document_open",
    "workbook_open",
    "wscript.shell",
    "powershell",
    "createobject",
    "urldownloadtofile",
    "cmd.exe",
    "shell(",
    "exec(",
];

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let slice = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn sector_slice(data: &[u8], sector_id: u32, sector_size: usize) -> Option<&[u8]> {
    let offset = (sector_id as usize)
        .checked_add(1)?
        .checked_mul(sector_size)?;
    let end = offset.checked_add(sector_size)?;
    data.get(offset..end)
}

fn decode_utf16le_name(raw: &[u8], byte_len: usize) -> String {
    let clamped = byte_len.min(raw.len()).min(64);
    let mut u16s = Vec::with_capacity(clamped / 2);
    let mut i = 0;
    while i + 1 < clamped {
        let code = u16::from_le_bytes([raw[i], raw[i + 1]]);
        if code == 0 {
            break;
        }
        u16s.push(code);
        i += 2;
    }
    String::from_utf16_lossy(&u16s)
}

/// Inspect raw bytes as an OLE2 CFBF container by parsing its header, FAT, directory entries,
/// and VBA stream payloads.
pub fn inspect_ole2(data: &[u8]) -> Ole2Findings {
    if data.len() < 8 || &data[..8] != OLE2_MAGIC {
        return Ole2Findings::default();
    }

    let mut findings = Ole2Findings {
        is_ole2: true,
        ..Ole2Findings::default()
    };

    // Parse 512-byte CFBF header if present.
    if data.len() >= 512 {
        let sector_shift = read_u16_le(data, 30).unwrap_or(9).clamp(9, 12);
        let sector_size = 1usize << sector_shift;
        findings.sector_size = sector_size;

        let first_dir_sector = read_u32_le(data, 48).unwrap_or(ENDOFCHAIN);

        // Read DIFAT (up to 109 FAT sector IDs stored in header offsets 76..512).
        let mut fat: Vec<u32> = Vec::new();
        for idx in 0..109.min(MAX_FAT_SECTORS) {
            let Some(fat_sid) = read_u32_le(data, 76 + idx * 4) else {
                break;
            };
            if fat_sid == FREESECT || fat_sid == ENDOFCHAIN {
                continue;
            }
            if let Some(sec) = sector_slice(data, fat_sid, sector_size) {
                for chunk in sec.as_chunks::<4>().0 {
                    fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
        }

        // Walk the Directory Stream chain via FAT (with cycle protection).
        let mut dir_entries: Vec<Ole2DirEntry> = Vec::new();
        let mut visited = HashSet::new();
        let mut cur = first_dir_sector;
        let mut steps = 0usize;

        while cur != ENDOFCHAIN && cur != FREESECT && steps < MAX_DIR_SECTORS {
            if !visited.insert(cur) {
                break;
            }
            steps += 1;
            let Some(sec) = sector_slice(data, cur, sector_size) else {
                break;
            };
            for entry_bytes in sec.as_chunks::<128>().0 {
                let entry_type = entry_bytes[66];
                if entry_type == 0 {
                    continue;
                }
                let name_len = read_u16_le(entry_bytes, 64).unwrap_or(0) as usize;
                let name = decode_utf16le_name(&entry_bytes[..64], name_len);
                if name.is_empty() {
                    continue;
                }
                let start_sector = read_u32_le(entry_bytes, 116).unwrap_or(ENDOFCHAIN);
                let stream_size = read_u32_le(entry_bytes, 120).unwrap_or(0);
                dir_entries.push(Ole2DirEntry {
                    name,
                    entry_type,
                    start_sector,
                    stream_size,
                });
            }
            cur = fat.get(cur as usize).copied().unwrap_or(ENDOFCHAIN);
        }

        let mut total_stream_bytes = 0usize;
        for entry in &dir_entries {
            findings.directory_entries.push(entry.name.clone());
            let lower = entry.name.to_ascii_lowercase();
            if VBA_DIR_MARKERS
                .iter()
                .any(|m| lower == *m || lower.contains(m))
            {
                findings.has_vba_macro = true;
            }

            // Read regular streams (entry_type == 2) via FAT chain to scan for VBA keywords.
            if entry.entry_type == 2
                && entry.stream_size > 0
                && total_stream_bytes < MAX_STREAM_READ_BYTES
            {
                let mut buf = Vec::new();
                let target_len = (entry.stream_size as usize)
                    .min(MAX_STREAM_READ_BYTES.saturating_sub(total_stream_bytes));
                let mut s_cur = entry.start_sector;
                let mut s_visited = HashSet::new();
                while s_cur != ENDOFCHAIN
                    && s_cur != FREESECT
                    && buf.len() < target_len
                    && s_visited.insert(s_cur)
                {
                    let Some(sec) = sector_slice(data, s_cur, sector_size) else {
                        break;
                    };
                    let take = (target_len - buf.len()).min(sec.len());
                    buf.extend_from_slice(&sec[..take]);
                    s_cur = fat.get(s_cur as usize).copied().unwrap_or(ENDOFCHAIN);
                }
                total_stream_bytes += buf.len();
                scan_payload_keywords(&buf, &mut findings.suspicious_keywords);
            }
        }
    }

    // Fallback raw scan for truncated OLE2 payloads or streams without a full FAT.
    let lower_ascii = String::from_utf8_lossy(data).to_ascii_lowercase();
    if !findings.has_vba_macro
        && (lower_ascii.contains("_vba_project")
            || lower_ascii.contains("vba_project")
            || contains_utf16le_ascii(data, "VBA")
            || contains_utf16le_ascii(data, "Macros"))
    {
        findings.has_vba_macro = true;
    }
    scan_payload_keywords(data, &mut findings.suspicious_keywords);
    findings.suspicious_keywords.sort();
    findings.suspicious_keywords.dedup();

    findings
}

fn scan_payload_keywords(buf: &[u8], out: &mut Vec<String>) {
    let lower = String::from_utf8_lossy(buf).to_ascii_lowercase();
    for &kw in SUSPICIOUS_VBA_KEYWORDS {
        if lower.contains(kw) {
            out.push(kw.to_string());
        }
    }
}

fn contains_utf16le_ascii(haystack: &[u8], needle: &str) -> bool {
    let pattern: Vec<u8> = needle.bytes().flat_map(|b| [b, 0]).collect();
    if pattern.is_empty() || haystack.len() < pattern.len() {
        return false;
    }
    haystack
        .windows(pattern.len())
        .any(|w| w == pattern.as_slice())
}

/// Build a valid synthetic OLE2 CFBF binary containing Root Entry, Macros storage,
/// VBA storage, and an AutoOpen stream with the given payload (useful for E2E tests).
pub fn build_synthetic_ole2_with_vba(vba_payload: &[u8]) -> Vec<u8> {
    let sector_size = 512usize;
    // Layout:
    // Header: bytes 0..512
    // Sector 0 (512..1024): FAT sector
    // Sector 1 (1024..1536): Directory sector (4 x 128-byte entries)
    // Sector 2 (1536..2048): AutoOpen stream payload (up to 512 bytes)
    let mut out = vec![0u8; sector_size * 4];

    // Header
    out[0..8].copy_from_slice(OLE2_MAGIC);
    out[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor version
    out[26..28].copy_from_slice(&0x0003u16.to_le_bytes()); // major version 3
    out[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // little-endian
    out[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector shift = 9 (512B)
    out[44..48].copy_from_slice(&1u32.to_le_bytes()); // num FAT sectors = 1
    out[48..52].copy_from_slice(&1u32.to_le_bytes()); // first directory sector = 1
                                                      // DIFAT[0] = sector 0, rest FREESECT
    out[76..80].copy_from_slice(&0u32.to_le_bytes());
    for i in 1..109 {
        out[76 + i * 4..80 + i * 4].copy_from_slice(&FREESECT.to_le_bytes());
    }

    // Sector 0: FAT
    let fat_off = sector_size;
    out[fat_off..fat_off + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes()); // FATSECT
    out[fat_off + 4..fat_off + 8].copy_from_slice(&ENDOFCHAIN.to_le_bytes()); // Dir sector 1
    out[fat_off + 8..fat_off + 12].copy_from_slice(&ENDOFCHAIN.to_le_bytes()); // Stream sector 2
    for i in 3..128 {
        out[fat_off + i * 4..fat_off + (i + 1) * 4].copy_from_slice(&FREESECT.to_le_bytes());
    }

    // Sector 1: Directory entries
    let dir_off = sector_size * 2;
    let payload_len = vba_payload.len().min(sector_size);
    write_dir_entry(
        &mut out[dir_off..dir_off + 128],
        "Root Entry",
        5,
        ENDOFCHAIN,
        0,
    );
    write_dir_entry(
        &mut out[dir_off + 128..dir_off + 256],
        "Macros",
        1,
        ENDOFCHAIN,
        0,
    );
    write_dir_entry(
        &mut out[dir_off + 256..dir_off + 384],
        "VBA",
        1,
        ENDOFCHAIN,
        0,
    );
    write_dir_entry(
        &mut out[dir_off + 384..dir_off + 512],
        "AutoOpen",
        2,
        2,
        payload_len as u32,
    );

    // Sector 2: Stream payload
    let data_off = sector_size * 3;
    out[data_off..data_off + payload_len].copy_from_slice(&vba_payload[..payload_len]);

    out
}

fn write_dir_entry(slot: &mut [u8], name: &str, entry_type: u8, start_sector: u32, size: u32) {
    let mut off = 0usize;
    for ch in name.encode_utf16() {
        if off + 2 > 62 {
            break;
        }
        slot[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        off += 2;
    }
    slot[off..off + 2].copy_from_slice(&0u16.to_le_bytes());
    let name_len = (off + 2) as u16;
    slot[64..66].copy_from_slice(&name_len.to_le_bytes());
    slot[66] = entry_type;
    slot[116..120].copy_from_slice(&start_sector.to_le_bytes());
    slot[120..124].copy_from_slice(&size.to_le_bytes());
}
