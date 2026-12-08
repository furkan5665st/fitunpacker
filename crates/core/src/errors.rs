/// Explains FreeArc / unarc.dll return codes in concise English.
pub fn explain_unarc_error(code: i32) -> &'static str {
    match code {
        0 => "Success",
        -1 => "General archive error (corrupt archive, low memory, or antivirus blocked a CLS plugin)",
        -2 => "Unsupported compression method or missing CLS plugin / arc.ini entry",
        -3 => "Canceled by user",
        -4 => "Unknown unarc error",
        -5 => "Out of memory — set a lower RAM limit (e.g. 2048 MB) and retry",
        -6 => "Read error (archive missing, locked, or corrupt)",
        -7 => "Corrupt archive data (verify download or torrent rehash)",
        -8 => "Unsupported FreeArc archive version",
        -9 => "Incorrect archive password",
        -10 => "Invalid or corrupt archive header",
        -11 => "Write error (disk full, permission denied, or path too long / non-ASCII)",
        -12 => "CRC mismatch (corrupt file or unstable RAM/XMP)",
        -14 => "Archive file not found or cannot be opened",
        _ => "Unknown FreeArc/unarc error code",
    }
}
