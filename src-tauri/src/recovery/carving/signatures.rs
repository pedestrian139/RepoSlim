//! Structured signature detectors & boundary walkers for 9 high-SNR file formats,
//! backed by a zero-copy 4 MiB chunk fast path + 64 KiB on-demand spillover window.

use crate::recovery::reader::{read_exact_unaligned, ReadFault, VolumeReader};

pub const SPILL_WINDOW_BYTES: usize = 64 * 1024;
const MAX_WALK_ITERATIONS: usize = 262_144;
const OFFICE_PROBE_BYTES: usize = 8 * 1024;
const MAX_OFFICE_CD_PROBE_BYTES: usize = 64 * 1024;

pub const MAX_JPEG_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_PNG_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_GIF_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_WEBP_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_PDF_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ZIP_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_7Z_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_MP4_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_SQLITE_BYTES: u64 = 256 * 1024 * 1024;

/// O(1) first-byte pre-filter table covering all 9 supported signatures.
/// - `0xFF`: JPEG
/// - `0x89`: PNG
/// - `0x47`: GIF (`'G'`)
/// - `0x52`: WebP (`'R'`)
/// - `0x25`: PDF (`'%'`)
/// - `0x50`: ZIP / Office (`'P'`)
/// - `0x37`: 7z (`'7'`)
/// - `0x00`: MP4 / MOV (4-byte big-endian `ftyp` box size high byte)
/// - `0x53`: SQLite (`'S'`)
pub const FIRST_BYTE_CANDIDATE: [bool; 256] = {
    let mut table = [false; 256];
    table[0xFF] = true;
    table[0x89] = true;
    table[b'G' as usize] = true;
    table[b'R' as usize] = true;
    table[b'%' as usize] = true;
    table[b'P' as usize] = true;
    table[b'7' as usize] = true;
    table[0x00] = true;
    table[b'S' as usize] = true;
    table
};

/// Recognized carved file formats (high-SNR structured formats only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarvedFormat {
    Jpeg,
    Png,
    Gif,
    Webp,
    Pdf,
    Zip,
    Docx,
    Xlsx,
    Pptx,
    SevenZ,
    Mp4,
    Mov,
    Sqlite,
}

impl CarvedFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Jpeg => "jpg",
            Self::Png => "png",
            Self::Gif => "gif",
            Self::Webp => "webp",
            Self::Pdf => "pdf",
            Self::Zip => "zip",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::SevenZ => "7z",
            Self::Mp4 => "mp4",
            Self::Mov => "mov",
            Self::Sqlite => "sqlite",
        }
    }

    pub fn folder_name(self) -> &'static str {
        match self {
            Self::Jpeg => "JPG",
            Self::Png => "PNG",
            Self::Gif => "GIF",
            Self::Webp => "WEBP",
            Self::Pdf => "PDF",
            Self::Zip => "ZIP",
            Self::Docx => "DOCX",
            Self::Xlsx => "XLSX",
            Self::Pptx => "PPTX",
            Self::SevenZ => "7Z",
            Self::Mp4 => "MP4",
            Self::Mov => "MOV",
            Self::Sqlite => "SQLITE",
        }
    }

    pub fn max_bytes(self) -> u64 {
        match self {
            Self::Jpeg => MAX_JPEG_BYTES,
            Self::Png => MAX_PNG_BYTES,
            Self::Gif => MAX_GIF_BYTES,
            Self::Webp => MAX_WEBP_BYTES,
            Self::Pdf => MAX_PDF_BYTES,
            Self::Zip | Self::Docx | Self::Xlsx | Self::Pptx => MAX_ZIP_BYTES,
            Self::SevenZ => MAX_7Z_BYTES,
            Self::Mp4 | Self::Mov => MAX_MP4_BYTES,
            Self::Sqlite => MAX_SQLITE_BYTES,
        }
    }
}

/// Verified carving hit returned by a structured boundary walker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvedHit {
    pub format: CarvedFormat,
    pub byte_len: u64,
    pub truncated: bool,
    pub header_sig: [u8; 16],
    pub header_sig_len: u8,
}

/// On-demand lookahead window reading directly from the current 4 MiB chunk first and
/// spilling past chunk end in 64 KiB windows so cross-boundary signatures are never missed.
pub struct CarveWindowReader<'a> {
    chunk_offset: u64,
    chunk: &'a [u8],
    volume_size: u64,
    reader: Option<&'a mut dyn VolumeReader>,
    spill_start: u64,
    spill_buf: Vec<u8>,
}

impl<'a> CarveWindowReader<'a> {
    pub fn new(
        chunk_offset: u64,
        chunk: &'a [u8],
        volume_size: u64,
        reader: &'a mut dyn VolumeReader,
    ) -> Self {
        Self {
            chunk_offset,
            chunk,
            volume_size,
            reader: Some(reader),
            spill_start: u64::MAX,
            spill_buf: Vec::new(),
        }
    }

    pub fn from_slice(data: &'a [u8]) -> Self {
        Self {
            chunk_offset: 0,
            chunk: data,
            volume_size: data.len() as u64,
            reader: None,
            spill_start: u64::MAX,
            spill_buf: Vec::new(),
        }
    }

    #[inline]
    pub fn volume_size(&self) -> u64 {
        self.volume_size
    }

    fn fill_spill(&mut self, abs_off: u64) -> Result<(), ReadFault> {
        let Some(reader) = self.reader.as_deref_mut() else {
            return Ok(());
        };
        if abs_off >= self.volume_size {
            return Ok(());
        }
        let avail = self.volume_size.saturating_sub(abs_off);
        let len = avail.min(SPILL_WINDOW_BYTES as u64) as usize;
        if self.spill_buf.len() != len {
            self.spill_buf.resize(len, 0);
        }
        match read_exact_unaligned(reader, abs_off, &mut self.spill_buf) {
            Ok(()) => {
                self.spill_start = abs_off;
                Ok(())
            }
            Err(ReadFault::Disconnected { message }) => {
                Err(ReadFault::Disconnected { message })
            }
            Err(ReadFault::Cancelled) => Err(ReadFault::Cancelled),
            Err(_) => {
                self.spill_start = u64::MAX;
                self.spill_buf.clear();
                Ok(())
            }
        }
    }

    /// Returns a contiguous slice starting at `abs_off` (up to `max_len` bytes).
    /// Returns an empty slice at EOF or on non-fatal lookahead read errors.
    pub fn peek_chunk_from(&mut self, abs_off: u64, max_len: usize) -> Result<&[u8], ReadFault> {
        if max_len == 0 || abs_off >= self.volume_size {
            return Ok(&[]);
        }
        let chunk_end = self.chunk_offset.saturating_add(self.chunk.len() as u64);
        if abs_off >= self.chunk_offset && abs_off < chunk_end {
            let rel = (abs_off - self.chunk_offset) as usize;
            let end = rel.saturating_add(max_len).min(self.chunk.len());
            return Ok(&self.chunk[rel..end]);
        }

        if self.reader.is_none() {
            return Ok(&[]);
        }

        let spill_end = self.spill_start.saturating_add(self.spill_buf.len() as u64);
        if self.spill_start == u64::MAX || abs_off < self.spill_start || abs_off >= spill_end {
            self.fill_spill(abs_off)?;
        }
        let new_spill_end = self.spill_start.saturating_add(self.spill_buf.len() as u64);
        if self.spill_start != u64::MAX && abs_off >= self.spill_start && abs_off < new_spill_end {
            let rel = (abs_off - self.spill_start) as usize;
            let end = rel.saturating_add(max_len).min(self.spill_buf.len());
            return Ok(&self.spill_buf[rel..end]);
        }
        Ok(&[])
    }

    /// Reads exactly `out.len()` bytes starting at `abs_off` across chunk/spill boundaries.
    /// Returns `Ok(false)` if fewer bytes are available or a non-fatal read error occurs.
    pub fn read_exact_into(&mut self, abs_off: u64, out: &mut [u8]) -> Result<bool, ReadFault> {
        if out.is_empty() {
            return Ok(true);
        }
        let Some(end_off) = abs_off.checked_add(out.len() as u64) else {
            return Ok(false);
        };
        if end_off > self.volume_size {
            return Ok(false);
        }
        let mut copied = 0usize;
        while copied < out.len() {
            let cur = abs_off.saturating_add(copied as u64);
            let want = out.len() - copied;
            let slice = self.peek_chunk_from(cur, want)?;
            if slice.is_empty() {
                return Ok(false);
            }
            let take = slice.len().min(want);
            out[copied..copied + take].copy_from_slice(&slice[..take]);
            copied += take;
        }
        Ok(true)
    }

    #[inline]
    pub fn read_byte(&mut self, abs_off: u64) -> Result<Option<u8>, ReadFault> {
        let mut b = [0u8; 1];
        if self.read_exact_into(abs_off, &mut b)? {
            Ok(Some(b[0]))
        } else {
            Ok(None)
        }
    }

    #[inline]
    pub fn read_u16_be(&mut self, abs_off: u64) -> Result<Option<u16>, ReadFault> {
        let mut b = [0u8; 2];
        if self.read_exact_into(abs_off, &mut b)? {
            Ok(Some(u16::from_be_bytes(b)))
        } else {
            Ok(None)
        }
    }

    #[inline]
    pub fn read_u16_le(&mut self, abs_off: u64) -> Result<Option<u16>, ReadFault> {
        let mut b = [0u8; 2];
        if self.read_exact_into(abs_off, &mut b)? {
            Ok(Some(u16::from_le_bytes(b)))
        } else {
            Ok(None)
        }
    }

    #[inline]
    pub fn read_u32_be(&mut self, abs_off: u64) -> Result<Option<u32>, ReadFault> {
        let mut b = [0u8; 4];
        if self.read_exact_into(abs_off, &mut b)? {
            Ok(Some(u32::from_be_bytes(b)))
        } else {
            Ok(None)
        }
    }

    #[inline]
    pub fn read_u32_le(&mut self, abs_off: u64) -> Result<Option<u32>, ReadFault> {
        let mut b = [0u8; 4];
        if self.read_exact_into(abs_off, &mut b)? {
            Ok(Some(u32::from_le_bytes(b)))
        } else {
            Ok(None)
        }
    }

    #[inline]
    pub fn read_u64_be(&mut self, abs_off: u64) -> Result<Option<u64>, ReadFault> {
        let mut b = [0u8; 8];
        if self.read_exact_into(abs_off, &mut b)? {
            Ok(Some(u64::from_be_bytes(b)))
        } else {
            Ok(None)
        }
    }

    #[inline]
    pub fn read_u64_le(&mut self, abs_off: u64) -> Result<Option<u64>, ReadFault> {
        let mut b = [0u8; 8];
        if self.read_exact_into(abs_off, &mut b)? {
            Ok(Some(u64::from_le_bytes(b)))
        } else {
            Ok(None)
        }
    }
}

fn make_hit(
    win: &mut CarveWindowReader<'_>,
    start: u64,
    format: CarvedFormat,
    byte_len: u64,
    truncated: bool,
) -> Result<CarvedHit, ReadFault> {
    let mut header_sig = [0u8; 16];
    let sig_len = byte_len.min(16) as usize;
    let ok = win.read_exact_into(start, &mut header_sig[..sig_len])?;
    let header_sig_len = if ok { sig_len as u8 } else { 0 };
    Ok(CarvedHit {
        format,
        byte_len,
        truncated,
        header_sig,
        header_sig_len,
    })
}

/// Probes a sector-aligned offset for any of the 9 structured signatures.
pub fn probe_signature_at(
    win: &mut CarveWindowReader<'_>,
    abs_off: u64,
    sector_step: u64,
) -> Result<Option<CarvedHit>, ReadFault> {
    let Some(b0) = win.read_byte(abs_off)? else {
        return Ok(None);
    };
    if !FIRST_BYTE_CANDIDATE[usize::from(b0)] {
        return Ok(None);
    }

    match b0 {
        0xFF => probe_jpeg(win, abs_off),
        0x89 => probe_png(win, abs_off),
        b'G' => probe_gif(win, abs_off),
        b'R' => probe_webp(win, abs_off),
        b'%' => probe_pdf(win, abs_off, sector_step.max(512)),
        b'P' => probe_zip_or_office(win, abs_off),
        b'7' => probe_7z(win, abs_off),
        0x00 => probe_mp4_or_mov(win, abs_off),
        b'S' => probe_sqlite(win, abs_off),
        _ => Ok(None),
    }
}

/// Pure slice wrapper exposed for unit tests and property-based fuzzing.
pub fn probe_signature_slice(data: &[u8]) -> Option<CarvedHit> {
    let mut win = CarveWindowReader::from_slice(data);
    probe_signature_at(&mut win, 0, 512).ok().flatten()
}

// ---------------------------------------------------------------------------
// 1. JPEG (.jpg) — Marker Walker (skips APPn/EXIF embedded thumbnails)
// ---------------------------------------------------------------------------
fn probe_jpeg(win: &mut CarveWindowReader<'_>, start: u64) -> Result<Option<CarvedHit>, ReadFault> {
    let mut hdr = [0u8; 4];
    if !win.read_exact_into(start, &mut hdr)? {
        return Ok(None);
    }
    if hdr[0] != 0xFF || hdr[1] != 0xD8 || hdr[2] != 0xFF {
        return Ok(None);
    }
    // Accept standard markers including all APP0..APP15 (0xE0..0xEF), DQT, DHT, SOF, etc.
    let first_marker = hdr[3];
    if first_marker < 0xC0 || first_marker == 0xD8 || first_marker == 0xD9 || first_marker == 0xFF {
        return Ok(None);
    }

    let limit = start
        .saturating_add(MAX_JPEG_BYTES)
        .min(win.volume_size());
    let mut pos = start.saturating_add(2);
    let mut saw_sos = false;

    for _ in 0..MAX_WALK_ITERATIONS {
        if pos >= limit {
            return if saw_sos {
                Ok(Some(make_hit(
                    win,
                    start,
                    CarvedFormat::Jpeg,
                    limit - start,
                    true,
                )?))
            } else {
                Ok(None)
            };
        }

        // Expect marker prefix 0xFF (skip any 0xFF fill bytes).
        let Some(b) = win.read_byte(pos)? else {
            return Ok(None);
        };
        if b != 0xFF {
            return Ok(None);
        }
        let mut mpos = pos.saturating_add(1);
        let marker = loop {
            if mpos >= limit {
                return Ok(None);
            }
            let Some(m) = win.read_byte(mpos)? else {
                return Ok(None);
            };
            if m != 0xFF {
                break m;
            }
            mpos = mpos.saturating_add(1);
        };

        if marker == 0x00 {
            return Ok(None);
        }
        if marker == 0xD9 {
            // Valid EOI only after at least one SOS scan!
            if !saw_sos {
                return Ok(None);
            }
            let end = mpos.saturating_add(1);
            return Ok(Some(make_hit(
                win,
                start,
                CarvedFormat::Jpeg,
                end - start,
                false,
            )?));
        }
        // Standalone markers without length field (TEM or RST0..RST7).
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            pos = mpos.saturating_add(1);
            continue;
        }
        // Reject unexpected embedded SOI or reserved low markers inside header structure.
        if marker < 0xC0 || marker == 0xD8 {
            return Ok(None);
        }

        let Some(seg_len) = win.read_u16_be(mpos.saturating_add(1))? else {
            return Ok(None);
        };
        if seg_len < 2 {
            return Ok(None);
        }
        let Some(next_pos) = mpos
            .saturating_add(1)
            .checked_add(u64::from(seg_len))
        else {
            return Ok(None);
        };
        if next_pos > limit {
            return if saw_sos {
                Ok(Some(make_hit(
                    win,
                    start,
                    CarvedFormat::Jpeg,
                    limit - start,
                    true,
                )?))
            } else {
                Ok(None)
            };
        }

        if marker != 0xDA {
            pos = next_pos;
            continue;
        }

        // Entered SOS (Start Of Scan): scan entropy-coded data until real EOI or next marker.
        saw_sos = true;
        let mut scan_pos = next_pos;
        let mut returned_to_marker = false;
        while scan_pos < limit {
            let chunk = win.peek_chunk_from(scan_pos, SPILL_WINDOW_BYTES)?;
            if chunk.is_empty() {
                break;
            }
            let rem_limit = (limit - scan_pos) as usize;
            let slice = &chunk[..chunk.len().min(rem_limit)];
            let Some(rel_ff) = slice.iter().position(|&x| x == 0xFF) else {
                scan_pos = scan_pos.saturating_add(slice.len() as u64);
                continue;
            };
            let ff_off = scan_pos.saturating_add(rel_ff as u64);
            let mut next_b_off = ff_off.saturating_add(1);
            let code = loop {
                if next_b_off >= limit {
                    return Ok(Some(make_hit(
                        win,
                        start,
                        CarvedFormat::Jpeg,
                        limit - start,
                        true,
                    )?));
                }
                let Some(cb) = win.read_byte(next_b_off)? else {
                    return Ok(Some(make_hit(
                        win,
                        start,
                        CarvedFormat::Jpeg,
                        limit - start,
                        true,
                    )?));
                };
                if cb != 0xFF {
                    break cb;
                }
                next_b_off = next_b_off.saturating_add(1);
            };
            if code == 0x00 || (0xD0..=0xD7).contains(&code) {
                scan_pos = next_b_off.saturating_add(1);
                continue;
            }
            if code == 0xD9 {
                let end = next_b_off.saturating_add(1);
                return Ok(Some(make_hit(
                    win,
                    start,
                    CarvedFormat::Jpeg,
                    end - start,
                    false,
                )?));
            }
            // Progressive JPEG: hand non-RST/non-EOI marker back to marker walker.
            if code >= 0xC0 && code != 0xD8 {
                pos = next_b_off.saturating_sub(1);
                returned_to_marker = true;
                break;
            }
            // Invalid bare marker inside entropy stream => reject corrupt candidate.
            return Ok(None);
        }

        if !returned_to_marker {
            return Ok(Some(make_hit(
                win,
                start,
                CarvedFormat::Jpeg,
                limit - start,
                true,
            )?));
        }
    }

    Ok(None)
}

// ---------------------------------------------------------------------------
// 2. PNG (.png) — Chunk Walker until IEND
// ---------------------------------------------------------------------------
fn probe_png(win: &mut CarveWindowReader<'_>, start: u64) -> Result<Option<CarvedHit>, ReadFault> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut hdr = [0u8; 16];
    if !win.read_exact_into(start, &mut hdr)? {
        return Ok(None);
    }
    if hdr[0..8] != PNG_SIG {
        return Ok(None);
    }
    let ihdr_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if ihdr_len != 13 || &hdr[12..16] != b"IHDR" {
        return Ok(None);
    }

    let limit = start.saturating_add(MAX_PNG_BYTES).min(win.volume_size());
    let mut pos = start.saturating_add(8);

    for _ in 0..MAX_WALK_ITERATIONS {
        if pos.saturating_add(12) > limit {
            return Ok(Some(make_hit(
                win,
                start,
                CarvedFormat::Png,
                limit - start,
                true,
            )?));
        }
        let mut ch = [0u8; 8];
        if !win.read_exact_into(pos, &mut ch)? {
            return Ok(None);
        }
        let data_len = u64::from(u32::from_be_bytes([ch[0], ch[1], ch[2], ch[3]]));
        let ctype = &ch[4..8];
        if !ctype.iter().all(|b| b.is_ascii_alphabetic()) {
            return Ok(None);
        }
        let Some(next) = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(data_len))
        else {
            return Ok(None);
        };
        if next > limit {
            return Ok(Some(make_hit(
                win,
                start,
                CarvedFormat::Png,
                limit - start,
                true,
            )?));
        }
        if ctype == b"IEND" {
            if data_len != 0 {
                return Ok(None);
            }
            return Ok(Some(make_hit(
                win,
                start,
                CarvedFormat::Png,
                next - start,
                false,
            )?));
        }
        pos = next;
    }

    Ok(None)
}

// ---------------------------------------------------------------------------
// 3. GIF (.gif) — Block Walker until 0x3B trailer
// ---------------------------------------------------------------------------
fn skip_gif_subblocks(
    win: &mut CarveWindowReader<'_>,
    mut pos: u64,
    limit: u64,
) -> Result<Option<u64>, ReadFault> {
    for _ in 0..MAX_WALK_ITERATIONS {
        if pos >= limit {
            return Ok(None);
        }
        let Some(len) = win.read_byte(pos)? else {
            return Ok(None);
        };
        pos = pos.saturating_add(1);
        if len == 0 {
            return Ok(Some(pos));
        }
        let Some(next) = pos.checked_add(u64::from(len)) else {
            return Ok(None);
        };
        if next > limit {
            return Ok(None);
        }
        pos = next;
    }
    Ok(None)
}

fn probe_gif(win: &mut CarveWindowReader<'_>, start: u64) -> Result<Option<CarvedHit>, ReadFault> {
    let mut hdr = [0u8; 13];
    if !win.read_exact_into(start, &mut hdr)? {
        return Ok(None);
    }
    if &hdr[0..6] != b"GIF87a" && &hdr[0..6] != b"GIF89a" {
        return Ok(None);
    }
    let width = u16::from_le_bytes([hdr[6], hdr[7]]);
    let height = u16::from_le_bytes([hdr[8], hdr[9]]);
    if width == 0 || height == 0 {
        return Ok(None);
    }
    let packed = hdr[10];
    let gct_bytes = if (packed & 0x80) != 0 {
        3u64 << ((packed & 0x07) + 1)
    } else {
        0
    };

    let limit = start.saturating_add(MAX_GIF_BYTES).min(win.volume_size());
    let Some(mut pos) = start.checked_add(13).and_then(|v| v.checked_add(gct_bytes)) else {
        return Ok(None);
    };
    if pos >= limit {
        return Ok(None);
    }

    let mut saw_image = false;
    for _ in 0..MAX_WALK_ITERATIONS {
        if pos >= limit {
            return Ok(None);
        }
        let Some(intro) = win.read_byte(pos)? else {
            return Ok(None);
        };
        pos = pos.saturating_add(1);
        match intro {
            0x3B => {
                if !saw_image {
                    return Ok(None);
                }
                return Ok(Some(make_hit(
                    win,
                    start,
                    CarvedFormat::Gif,
                    pos - start,
                    false,
                )?));
            }
            0x2C => {
                // Image descriptor: 9 bytes + optional LCT + LZW min code size + sub-blocks.
                let mut desc = [0u8; 9];
                if !win.read_exact_into(pos, &mut desc)? {
                    return Ok(None);
                }
                let l_packed = desc[8];
                let lct_bytes = if (l_packed & 0x80) != 0 {
                    3u64 << ((l_packed & 0x07) + 1)
                } else {
                    0
                };
                let Some(lzw_off) = pos.checked_add(9).and_then(|v| v.checked_add(lct_bytes)) else {
                    return Ok(None);
                };
                if lzw_off >= limit {
                    return Ok(None);
                }
                let Some(min_code) = win.read_byte(lzw_off)? else {
                    return Ok(None);
                };
                if min_code > 12 {
                    return Ok(None);
                }
                let Some(next) = skip_gif_subblocks(win, lzw_off.saturating_add(1), limit)? else {
                    return Ok(None);
                };
                saw_image = true;
                pos = next;
            }
            0x21 => {
                // Extension introducer: label byte + sub-blocks.
                let Some(next) = skip_gif_subblocks(win, pos.saturating_add(1), limit)? else {
                    return Ok(None);
                };
                pos = next;
            }
            _ => return Ok(None),
        }
    }

    Ok(None)
}

// ---------------------------------------------------------------------------
// 4. WebP (.webp) — RIFF size validation
// ---------------------------------------------------------------------------
fn probe_webp(win: &mut CarveWindowReader<'_>, start: u64) -> Result<Option<CarvedHit>, ReadFault> {
    let mut hdr = [0u8; 16];
    if !win.read_exact_into(start, &mut hdr)? {
        return Ok(None);
    }
    if &hdr[0..4] != b"RIFF" || &hdr[8..12] != b"WEBP" {
        return Ok(None);
    }
    let riff_len = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
    if riff_len < 12 {
        return Ok(None);
    }
    let subchunk = &hdr[12..16];
    if subchunk != b"VP8 " && subchunk != b"VP8L" && subchunk != b"VP8X" {
        return Ok(None);
    }
    let Some(total) = 8u64.checked_add(riff_len) else {
        return Ok(None);
    };
    if total > MAX_WEBP_BYTES {
        return Ok(None);
    }
    let truncated = start.saturating_add(total) > win.volume_size();
    let byte_len = total.min(win.volume_size().saturating_sub(start));
    Ok(Some(make_hit(
        win,
        start,
        CarvedFormat::Webp,
        byte_len,
        truncated,
    )?))
}

// ---------------------------------------------------------------------------
// 5. PDF (.pdf) — incremental %%EOF scanner with anti-concatenation guard
// ---------------------------------------------------------------------------
fn is_known_other_magic_prefix(slice: &[u8]) -> bool {
    if slice.len() < 4 {
        return false;
    }
    slice.starts_with(b"\xFF\xD8\xFF")
        || slice.starts_with(b"\x89PNG")
        || slice.starts_with(b"GIF8")
        || slice.starts_with(b"RIFF")
        || slice.starts_with(b"PK\x03\x04")
        || slice.starts_with(b"7z\xBC\xAF")
        || slice.starts_with(b"SQLite format 3\0")
        || (slice.len() >= 8 && &slice[4..8] == b"ftyp")
}

fn probe_pdf(
    win: &mut CarveWindowReader<'_>,
    start: u64,
    sector_step: u64,
) -> Result<Option<CarvedHit>, ReadFault> {
    let mut hdr = [0u8; 9];
    if !win.read_exact_into(start, &mut hdr)? {
        return Ok(None);
    }
    if !hdr.starts_with(b"%PDF-1.") && !hdr.starts_with(b"%PDF-2.") {
        return Ok(None);
    }
    if !hdr[7].is_ascii_digit() || !matches!(hdr[8], b'\r' | b'\n' | b' ' | b'\t') {
        return Ok(None);
    }

    let limit = start.saturating_add(MAX_PDF_BYTES).min(win.volume_size());
    let mut pos = start.saturating_add(9);
    let mut last_eof_end: Option<u64> = None;
    let mut view_buf = Vec::new();

    while pos < limit {
        let rem = (limit - pos) as usize;
        let view_len = {
            let chunk = win.peek_chunk_from(pos, SPILL_WINDOW_BYTES)?;
            if chunk.is_empty() {
                break;
            }
            let len = chunk.len().min(rem);
            view_buf.clear();
            view_buf.extend_from_slice(&chunk[..len]);
            len
        };

        // Track any sector-aligned new `%PDF-` header to prevent concatenating two adjacent PDFs.
        let mut next_pdf_boundary: Option<u64> = None;
        let mut rel = 0usize;
        while rel < view_len {
            let abs = pos.saturating_add(rel as u64);
            if abs > start && abs.is_multiple_of(sector_step) {
                let mut probe = [0u8; 5];
                if win.read_exact_into(abs, &mut probe)? && &probe == b"%PDF-" {
                    next_pdf_boundary = Some(abs);
                    break;
                }
            }
            rel = rel.saturating_add(sector_step as usize - ((abs % sector_step) as usize));
        }

        let search_end = match next_pdf_boundary {
            Some(b) => (b - pos) as usize,
            None => view_len,
        };
        let search_slice = &view_buf[..search_end];

        // Search all `%%EOF` markers inside `search_slice`.
        let mut s_idx = 0usize;
        let mut closed_here = false;
        while s_idx + 5 <= search_slice.len() {
            let Some(found) = search_slice[s_idx..]
                .windows(5)
                .position(|w| w == b"%%EOF")
            else {
                break;
            };
            let eof_start = pos.saturating_add((s_idx + found) as u64);
            let mut eof_end = eof_start.saturating_add(5);
            // Include optional trailing EOL (`\r\n`, `\n`, or `\r`).
            if let Some(b1) = win.read_byte(eof_end)? {
                if b1 == b'\r' {
                    eof_end = eof_end.saturating_add(1);
                    if win.read_byte(eof_end)? == Some(b'\n') {
                        eof_end = eof_end.saturating_add(1);
                    }
                } else if b1 == b'\n' {
                    eof_end = eof_end.saturating_add(1);
                }
            }
            last_eof_end = Some(eof_end);

            // Inspect up to 64 bytes after `%%EOF` to decide whether an incremental update follows
            // or whether we hit slack space / another file / binary non-PDF bytes.
            let mut look_off = eof_end;
            let mut skipped_ws = 0usize;
            while skipped_ws < 64 && look_off < limit {
                let Some(lb) = win.read_byte(look_off)? else {
                    break;
                };
                if matches!(lb, b' ' | b'\t' | b'\r' | b'\n') {
                    look_off = look_off.saturating_add(1);
                    skipped_ws += 1;
                } else {
                    break;
                }
            }
            let mut tail_probe = [0u8; 16];
            let tail_avail = (limit.saturating_sub(look_off)).min(16) as usize;
            if tail_avail == 0 {
                closed_here = true;
                break;
            }
            if !win.read_exact_into(look_off, &mut tail_probe[..tail_avail])? {
                closed_here = true;
                break;
            }
            let tail = &tail_probe[..tail_avail];
            let looks_like_incremental = tail.starts_with(b"%")
                || tail[0].is_ascii_digit()
                || tail.starts_with(b"xref")
                || tail.starts_with(b"trailer")
                || tail.starts_with(b"startxref");
            let looks_like_boundary = tail[0] == 0x00
                || tail.starts_with(b"%PDF-")
                || is_known_other_magic_prefix(tail)
                || !looks_like_incremental;
            if looks_like_boundary {
                closed_here = true;
                break;
            }

            s_idx = s_idx + found + 5;
        }

        if closed_here || next_pdf_boundary.is_some() {
            break;
        }
        // Keep 4-byte overlap so `%%EOF` split across 64 KiB spillover windows is caught.
        let step = view_len.saturating_sub(4).max(1);
        pos = pos.saturating_add(step as u64);
    }

    let Some(end) = last_eof_end else {
        return Ok(None);
    };
    Ok(Some(make_hit(
        win,
        start,
        CarvedFormat::Pdf,
        end - start,
        false,
    )?))
}

// ---------------------------------------------------------------------------
// 6. ZIP / Office (.zip / .docx / .xlsx / .pptx) — validated EOCD walker
// ---------------------------------------------------------------------------
fn classify_office_bytes(bytes: &[u8]) -> Option<CarvedFormat> {
    let has_content_types = bytes
        .windows(b"[Content_Types].xml".len())
        .any(|w| w == b"[Content_Types].xml");
    if !has_content_types {
        return None;
    }
    if bytes.windows(5).any(|w| w == b"word/") {
        Some(CarvedFormat::Docx)
    } else if bytes.windows(3).any(|w| w == b"xl/") {
        Some(CarvedFormat::Xlsx)
    } else if bytes.windows(4).any(|w| w == b"ppt/") {
        Some(CarvedFormat::Pptx)
    } else {
        None
    }
}

fn probe_zip_or_office(
    win: &mut CarveWindowReader<'_>,
    start: u64,
) -> Result<Option<CarvedHit>, ReadFault> {
    let mut lfh = [0u8; 30];
    if !win.read_exact_into(start, &mut lfh)? {
        return Ok(None);
    }
    if &lfh[0..4] != b"PK\x03\x04" {
        return Ok(None);
    }
    let method = u16::from_le_bytes([lfh[8], lfh[9]]);
    if !matches!(method, 0 | 8 | 9 | 12 | 14 | 93 | 98) {
        return Ok(None);
    }
    let name_len = usize::from(u16::from_le_bytes([lfh[26], lfh[27]]));
    let extra_len = usize::from(u16::from_le_bytes([lfh[28], lfh[29]]));
    if name_len == 0 || name_len > 4096 || extra_len > 4096 {
        return Ok(None);
    }
    let first_name_probe = name_len.min(32);
    let mut name_buf = [0u8; 32];
    if !win.read_exact_into(start.saturating_add(30), &mut name_buf[..first_name_probe])? {
        return Ok(None);
    }
    if name_buf[..first_name_probe]
        .iter()
        .any(|&b| b < 0x20 || b == 0x7F)
    {
        return Ok(None);
    }

    let limit = start.saturating_add(MAX_ZIP_BYTES).min(win.volume_size());

    // Probe up to first 8 KiB of local file headers for Office classification.
    let probe_len = (limit - start).min(OFFICE_PROBE_BYTES as u64) as usize;
    let mut office_buf = vec![0u8; probe_len];
    let mut format = if win.read_exact_into(start, &mut office_buf)? {
        classify_office_bytes(&office_buf).unwrap_or(CarvedFormat::Zip)
    } else {
        CarvedFormat::Zip
    };

    // Scan forward for the first valid EOCD (`PK\x05\x06`) whose CD offset points at `PK\x01\x02`.
    let mut pos = start.saturating_add(30);
    let mut scan_buf = Vec::new();
    while pos < limit {
        let rem = (limit - pos) as usize;
        let scan_len = {
            let chunk = win.peek_chunk_from(pos, SPILL_WINDOW_BYTES)?;
            if chunk.is_empty() {
                break;
            }
            let len = chunk.len().min(rem);
            scan_buf.clear();
            scan_buf.extend_from_slice(&chunk[..len]);
            len
        };
        let slice = &scan_buf[..scan_len];
        let mut idx = 0usize;
        while idx + 4 <= slice.len() {
            let Some(found) = slice[idx..]
                .windows(4)
                .position(|w| w == b"PK\x05\x06")
            else {
                break;
            };
            let eocd_off = pos.saturating_add((idx + found) as u64);
            let mut eocd = [0u8; 22];
            if win.read_exact_into(eocd_off, &mut eocd)? {
                let disk_num = u16::from_le_bytes([eocd[4], eocd[5]]);
                let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
                let cd_entries = u16::from_le_bytes([eocd[10], eocd[11]]);
                let cd_size = u64::from(u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]));
                let cd_offset = u64::from(u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]));
                let comment_len = u64::from(u16::from_le_bytes([eocd[20], eocd[21]]));

                if disk_num == 0 && cd_disk == 0 && cd_entries >= 1 && cd_size >= 46 {
                    if let (Some(cd_abs), Some(cd_end), Some(total_end)) = (
                        start.checked_add(cd_offset),
                        start.checked_add(cd_offset).and_then(|v| v.checked_add(cd_size)),
                        eocd_off.checked_add(22).and_then(|v| v.checked_add(comment_len)),
                    ) {
                        if cd_offset >= 30 && cd_end <= eocd_off && total_end <= limit {
                            let mut cd_sig = [0u8; 4];
                            if win.read_exact_into(cd_abs, &mut cd_sig)? && &cd_sig == b"PK\x01\x02" {
                                // Fallback Office check on Central Directory if local headers > 8 KiB.
                                if format == CarvedFormat::Zip
                                    && cd_size <= MAX_OFFICE_CD_PROBE_BYTES as u64
                                {
                                    let mut cd_buf = vec![0u8; cd_size as usize];
                                    if win.read_exact_into(cd_abs, &mut cd_buf)? {
                                        if let Some(office) = classify_office_bytes(&cd_buf) {
                                            format = office;
                                        }
                                    }
                                }
                                return Ok(Some(make_hit(
                                    win,
                                    start,
                                    format,
                                    total_end - start,
                                    false,
                                )?));
                            }
                        }
                    }
                }
            }
            idx = idx + found + 4;
        }
        let step = slice.len().saturating_sub(3).max(1);
        pos = pos.saturating_add(step as u64);
    }

    Ok(None)
}

// ---------------------------------------------------------------------------
// 7. 7z (.7z) — exact 32-byte Start Header arithmetic
// ---------------------------------------------------------------------------
fn probe_7z(win: &mut CarveWindowReader<'_>, start: u64) -> Result<Option<CarvedHit>, ReadFault> {
    const SEVENZ_SIG: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
    let mut hdr = [0u8; 32];
    if !win.read_exact_into(start, &mut hdr)? {
        return Ok(None);
    }
    if hdr[0..6] != SEVENZ_SIG || hdr[6] != 0 {
        return Ok(None);
    }
    let next_hdr_off = u64::from_le_bytes([
        hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17], hdr[18], hdr[19],
    ]);
    let next_hdr_size = u64::from_le_bytes([
        hdr[20], hdr[21], hdr[22], hdr[23], hdr[24], hdr[25], hdr[26], hdr[27],
    ]);
    if next_hdr_size == 0 {
        return Ok(None);
    }
    let Some(total) = 32u64
        .checked_add(next_hdr_off)
        .and_then(|v| v.checked_add(next_hdr_size))
    else {
        return Ok(None);
    };
    if total > MAX_7Z_BYTES {
        return Ok(None);
    }
    let truncated = start.saturating_add(total) > win.volume_size();
    let byte_len = total.min(win.volume_size().saturating_sub(start));
    Ok(Some(make_hit(
        win,
        start,
        CarvedFormat::SevenZ,
        byte_len,
        truncated,
    )?))
}

// ---------------------------------------------------------------------------
// 8. MP4 / MOV (.mp4 / .mov) — ISOBMFF top-level Box Walker
// ---------------------------------------------------------------------------
fn is_valid_isobmff_box(box_type: &[u8; 4]) -> bool {
    matches!(
        box_type,
        b"ftyp"
            | b"moov"
            | b"mdat"
            | b"free"
            | b"skip"
            | b"wide"
            | b"uuid"
            | b"meta"
            | b"udta"
            | b"pdin"
            | b"moof"
            | b"mfra"
            | b"styp"
            | b"sidx"
            | b"prft"
    )
}

fn probe_mp4_or_mov(
    win: &mut CarveWindowReader<'_>,
    start: u64,
) -> Result<Option<CarvedHit>, ReadFault> {
    let mut hdr = [0u8; 24];
    if !win.read_exact_into(start, &mut hdr[..16])? {
        return Ok(None);
    }
    if &hdr[4..8] != b"ftyp" {
        return Ok(None);
    }
    let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let (ftyp_size, brand_off) = if size32 == 1 {
        if !win.read_exact_into(start, &mut hdr[..24])? {
            return Ok(None);
        }
        let ext = u64::from_be_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);
        if !(24..=4096).contains(&ext) {
            return Ok(None);
        }
        (ext, 16usize)
    } else if (16..=4096).contains(&size32) {
        (u64::from(size32), 8usize)
    } else {
        return Ok(None);
    };
    let brand = &hdr[brand_off..brand_off + 4];
    if !brand.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return Ok(None);
    }
    let format = if brand == b"qt  " {
        CarvedFormat::Mov
    } else {
        CarvedFormat::Mp4
    };

    let limit = start.saturating_add(MAX_MP4_BYTES).min(win.volume_size());
    let Some(mut pos) = start.checked_add(ftyp_size) else {
        return Ok(None);
    };
    let mut saw_moov_or_mdat = false;

    for _ in 0..MAX_WALK_ITERATIONS {
        if pos.saturating_add(8) > limit {
            break;
        }
        let mut bh = [0u8; 8];
        if !win.read_exact_into(pos, &mut bh)? {
            break;
        }
        let bsize32 = u32::from_be_bytes([bh[0], bh[1], bh[2], bh[3]]);
        let btype = [bh[4], bh[5], bh[6], bh[7]];
        // Stop cleanly before an adjacent MP4/MOV file's `ftyp` header.
        if &btype == b"ftyp" || !is_valid_isobmff_box(&btype) {
            break;
        }
        let box_size = if bsize32 == 1 {
            let Some(ext) = win.read_u64_be(pos.saturating_add(8))? else {
                break;
            };
            if ext < 16 {
                break;
            }
            ext
        } else if bsize32 == 0 {
            // Extends to end of file/limit; only trust if we already saw moov/mdat.
            if !saw_moov_or_mdat {
                return Ok(None);
            }
            pos = limit;
            break;
        } else if bsize32 < 8 {
            break;
        } else {
            u64::from(bsize32)
        };

        let Some(next) = pos.checked_add(box_size) else {
            break;
        };
        if next > limit {
            if saw_moov_or_mdat {
                return Ok(Some(make_hit(
                    win,
                    start,
                    format,
                    limit - start,
                    true,
                )?));
            }
            return Ok(None);
        }
        if &btype == b"moov" || &btype == b"mdat" {
            saw_moov_or_mdat = true;
        }
        pos = next;
    }

    if !saw_moov_or_mdat {
        return Ok(None);
    }
    Ok(Some(make_hit(
        win,
        start,
        format,
        pos - start,
        false,
    )?))
}

// ---------------------------------------------------------------------------
// 9. SQLite (.sqlite) — exact page_size * page_count
// ---------------------------------------------------------------------------
fn probe_sqlite(
    win: &mut CarveWindowReader<'_>,
    start: u64,
) -> Result<Option<CarvedHit>, ReadFault> {
    const SQLITE_SIG: &[u8; 16] = b"SQLite format 3\0";
    let mut hdr = [0u8; 32];
    if !win.read_exact_into(start, &mut hdr)? {
        return Ok(None);
    }
    if &hdr[0..16] != SQLITE_SIG {
        return Ok(None);
    }
    let raw_page_size = u16::from_be_bytes([hdr[16], hdr[17]]);
    let page_size: u64 = if raw_page_size == 1 {
        65_536
    } else if raw_page_size.is_power_of_two() && (512..=32_768).contains(&raw_page_size) {
        u64::from(raw_page_size)
    } else {
        return Ok(None);
    };
    let page_count = u64::from(u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]));
    if page_count == 0 {
        return Ok(None);
    }
    let Some(total) = page_size.checked_mul(page_count) else {
        return Ok(None);
    };
    if total > MAX_SQLITE_BYTES {
        return Ok(None);
    }
    let truncated = start.saturating_add(total) > win.volume_size();
    let byte_len = total.min(win.volume_size().saturating_sub(start));
    Ok(Some(make_hit(
        win,
        start,
        CarvedFormat::Sqlite,
        byte_len,
        truncated,
    )?))
}
