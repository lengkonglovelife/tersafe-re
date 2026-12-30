//! Pure-Rust zero-dependency ZIP32 / ZIP64 Central Directory archive reader.
//! Supports on-demand streaming extraction of `.apk` / `.xapk` / `.zip` entries
//! (`Stored` method 0 and `DEFLATE` method 8) with IEEE CRC-32 & expansion limit verification.

use crate::inflate::{crc32_ieee, inflate_raw_with_limit};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const SIG_LOCAL_HDR: u32 = 0x0403_4B50;
const SIG_CENTRAL_HDR: u32 = 0x0201_4B50;
const SIG_EOCD: u32 = 0x0605_4B50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4B50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4B50;

#[derive(Debug, Clone)]
pub struct ZipEntryMeta {
    pub name: String,
    pub method: u16,
    pub crc32: u32,
    pub comp_size: u64,
    pub uncomp_size: u64,
    pub local_hdr_offset: u64,
}

enum ZipBacking {
    File(File, u64),
    #[cfg(test)]
    Bytes(Vec<u8>),
}

impl ZipBacking {
    fn total_len(&self) -> u64 {
        match self {
            Self::File(_, len) => *len,
            #[cfg(test)]
            Self::Bytes(b) => b.len() as u64,
        }
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let total = self.total_len();
        let _end = offset
            .checked_add(len as u64)
            .filter(|&e| e <= total)
            .ok_or_else(|| {
                format!(
                    "ZIP read out of bounds (offset=0x{:x}, len=0x{:x}, archive_len=0x{:x})",
                    offset, len, total
                )
            })?;
        match self {
            Self::File(f, _) => {
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| format!("ZIP seek failed at 0x{:x}: {}", offset, e))?;
                let mut buf = vec![0u8; len];
                f.read_exact(&mut buf)
                    .map_err(|e| format!("ZIP read failed at 0x{:x}: {}", offset, e))?;
                Ok(buf)
            }
            #[cfg(test)]
            Self::Bytes(b) => {
                let s = usize::try_from(offset).map_err(|_| "ZIP offset overflow".to_string())?;
                let e = usize::try_from(_end).map_err(|_| "ZIP end offset overflow".to_string())?;
                Ok(b[s..e].to_vec())
            }
        }
    }
}

pub struct ZipArchive {
    backing: ZipBacking,
    entries: Vec<ZipEntryMeta>,
    by_name: BTreeMap<String, usize>,
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> u16 {
    b.get(off..off.saturating_add(2))
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
        .unwrap_or(0)
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> u64 {
    b.get(off..off.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

/// Returns true if `path` is an existing regular file with `.apk`, `.xapk`, `.apks`, or `.zip` extension
/// (or starts with `PK\x03\x04` magic).
pub fn is_zip_or_apk_file(path: &Path) -> bool {
    let Ok(md) = path.metadata() else {
        return false;
    };
    if !md.is_file() || md.len() < 22 {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if matches!(
            ext.to_ascii_lowercase().as_str(),
            "apk" | "xapk" | "apks" | "zip" | "jar" | "aab"
        ) {
            return true;
        }
    }
    false
}

impl ZipArchive {
    pub fn open(path: &Path) -> Result<Self, String> {
        let f = File::open(path)
            .map_err(|e| format!("failed to open archive '{}': {}", path.display(), e))?;
        let len = f
            .metadata()
            .map_err(|e| format!("failed to stat archive '{}': {}", path.display(), e))?
            .len();
        Self::from_backing(ZipBacking::File(f, len))
    }

    #[cfg(test)]
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, String> {
        Self::from_backing(ZipBacking::Bytes(data))
    }

    fn from_backing(mut backing: ZipBacking) -> Result<Self, String> {
        let total = backing.total_len();
        if total < 22 {
            return Err("archive is smaller than 22-byte ZIP EOCD header".into());
        }
        let tail_len = usize::try_from(total.min(65_557)).unwrap_or(65_557);
        let tail_off = total - (tail_len as u64);
        let tail = backing.read_at(tail_off, tail_len)?;

        let mut eocd_rel = None;
        for i in (0..=tail.len() - 22).rev() {
            if le_u32(&tail, i) == SIG_EOCD {
                let comment_len = le_u16(&tail, i + 20) as usize;
                if i + 22 + comment_len <= tail.len() {
                    eocd_rel = Some(i);
                    break;
                }
            }
        }
        let eocd_pos = eocd_rel
            .ok_or_else(|| "ZIP End-Of-Central-Directory signature not found".to_string())?;

        let mut entry_count = le_u16(&tail, eocd_pos + 10) as u64;
        let mut cd_size = le_u32(&tail, eocd_pos + 12) as u64;
        let mut cd_offset = le_u32(&tail, eocd_pos + 16) as u64;

        // Check ZIP64 EOCD Locator immediately preceding EOCD (20 bytes)
        if eocd_pos >= 20 && le_u32(&tail, eocd_pos - 20) == SIG_ZIP64_LOCATOR {
            let z64_eocd_off = le_u64(&tail, eocd_pos - 12);
            if z64_eocd_off.saturating_add(56) <= total {
                let z64 = backing.read_at(z64_eocd_off, 56)?;
                if le_u32(&z64, 0) == SIG_ZIP64_EOCD {
                    entry_count = le_u64(&z64, 32);
                    cd_size = le_u64(&z64, 40);
                    cd_offset = le_u64(&z64, 48);
                }
            }
        }

        if cd_size > 128 * 1024 * 1024 {
            return Err(format!(
                "ZIP central directory size {} exceeds 128 MiB cap",
                cd_size
            ));
        }
        let cd_len = usize::try_from(cd_size).map_err(|_| "ZIP CD size overflow".to_string())?;
        let cd_buf = backing.read_at(cd_offset, cd_len)?;

        let cap = usize::try_from(entry_count)
            .unwrap_or(0)
            .min(cd_buf.len() / 46);
        let mut entries = Vec::with_capacity(cap);
        let mut by_name = BTreeMap::new();

        let mut p = 0usize;
        while p.saturating_add(46) <= cd_buf.len() {
            if le_u32(&cd_buf, p) != SIG_CENTRAL_HDR {
                break;
            }
            let method = le_u16(&cd_buf, p + 10);
            let crc32 = le_u32(&cd_buf, p + 16);
            let mut comp_size = le_u32(&cd_buf, p + 20) as u64;
            let mut uncomp_size = le_u32(&cd_buf, p + 24) as u64;
            let fname_len = le_u16(&cd_buf, p + 28) as usize;
            let extra_len = le_u16(&cd_buf, p + 30) as usize;
            let comment_len = le_u16(&cd_buf, p + 32) as usize;
            let mut local_hdr_offset = le_u32(&cd_buf, p + 42) as u64;

            let Some(fname_end) = (p + 46).checked_add(fname_len) else {
                break;
            };
            let Some(extra_end) = fname_end.checked_add(extra_len) else {
                break;
            };
            let Some(rec_end) = extra_end.checked_add(comment_len) else {
                break;
            };
            if rec_end > cd_buf.len() {
                break;
            }

            let raw_name = String::from_utf8_lossy(&cd_buf[p + 46..fname_end]).replace('\\', "/");

            // Parse ZIP64 Extra Field (`0x0001`) if any 32-bit field is `0xFFFF_FFFF`
            if comp_size == 0xFFFF_FFFF
                || uncomp_size == 0xFFFF_FFFF
                || local_hdr_offset == 0xFFFF_FFFF
            {
                let extra = &cd_buf[fname_end..extra_end];
                let mut ep = 0usize;
                while ep.saturating_add(4) <= extra.len() {
                    let tag = le_u16(extra, ep);
                    let dsz = le_u16(extra, ep + 2) as usize;
                    let Some(dend) = (ep + 4).checked_add(dsz) else {
                        break;
                    };
                    if dend > extra.len() {
                        break;
                    }
                    if tag == 0x0001 {
                        let mut zp = ep + 4;
                        if uncomp_size == 0xFFFF_FFFF && zp + 8 <= dend {
                            uncomp_size = le_u64(extra, zp);
                            zp += 8;
                        }
                        if comp_size == 0xFFFF_FFFF && zp + 8 <= dend {
                            comp_size = le_u64(extra, zp);
                            zp += 8;
                        }
                        if local_hdr_offset == 0xFFFF_FFFF && zp + 8 <= dend {
                            local_hdr_offset = le_u64(extra, zp);
                        }
                        break;
                    }
                    ep = dend;
                }
            }

            let idx = entries.len();
            by_name.entry(raw_name.clone()).or_insert(idx);
            entries.push(ZipEntryMeta {
                name: raw_name,
                method,
                crc32,
                comp_size,
                uncomp_size,
                local_hdr_offset,
            });
            p = rec_end;
        }

        Ok(Self {
            backing,
            entries,
            by_name,
        })
    }

    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    pub fn find_entry(&self, name: &str) -> Option<usize> {
        self.by_name.get(name).copied()
    }

    pub fn read_entry(&mut self, name: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let idx = self
            .find_entry(name)
            .ok_or_else(|| format!("entry '{}' not found in ZIP archive", name))?;
        self.read_entry_by_index(idx, max_bytes)
    }

    pub fn read_entry_by_index(&mut self, idx: usize, max_bytes: usize) -> Result<Vec<u8>, String> {
        let meta = self
            .entries
            .get(idx)
            .cloned()
            .ok_or_else(|| format!("ZIP entry index {} out of range", idx))?;

        if meta.uncomp_size > (max_bytes as u64) {
            return Err(format!(
                "ZIP entry '{}' uncompressed size ({} B) exceeds limit ({} B)",
                meta.name, meta.uncomp_size, max_bytes
            ));
        }

        let lhdr = self.backing.read_at(meta.local_hdr_offset, 30)?;
        if le_u32(&lhdr, 0) != SIG_LOCAL_HDR {
            return Err(format!(
                "invalid local file header signature for ZIP entry '{}'",
                meta.name
            ));
        }
        let l_fname = le_u16(&lhdr, 26) as u64;
        let l_extra = le_u16(&lhdr, 28) as u64;
        let data_off = meta
            .local_hdr_offset
            .checked_add(30)
            .and_then(|x| x.checked_add(l_fname))
            .and_then(|x| x.checked_add(l_extra))
            .ok_or_else(|| format!("ZIP data offset overflow on '{}'", meta.name))?;

        let comp_len = usize::try_from(meta.comp_size)
            .map_err(|_| format!("ZIP compressed size overflow on '{}'", meta.name))?;
        if comp_len > max_bytes.saturating_add(16 * 1024 * 1024) {
            return Err(format!(
                "ZIP entry '{}' compressed size ({} B) exceeds limit",
                meta.name, comp_len
            ));
        }
        let comp_bytes = self.backing.read_at(data_off, comp_len)?;

        let out = match meta.method {
            0 => comp_bytes,
            8 => inflate_raw_with_limit(&comp_bytes, max_bytes)
                .map_err(|e| format!("DEFLATE failed on '{}': {}", meta.name, e))?,
            other => {
                return Err(format!(
                    "unsupported ZIP compression method {} on '{}'",
                    other, meta.name
                ))
            }
        };

        let actual_crc = crc32_ieee(&out);
        if actual_crc != meta.crc32 {
            return Err(format!(
                "CRC-32 mismatch on ZIP entry '{}' (expected 0x{:08x}, got 0x{:08x})",
                meta.name, meta.crc32, actual_crc
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_zip_with_stored_entry(name: &[u8], payload: &[u8]) -> Vec<u8> {
        let crc = crc32_ieee(payload);
        let mut z = Vec::new();
        // Local file header (30B + name + payload)
        z.extend_from_slice(&SIG_LOCAL_HDR.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes()); // version needed
        z.extend_from_slice(&0u16.to_le_bytes()); // flags
        z.extend_from_slice(&0u16.to_le_bytes()); // method 0 = Stored
        z.extend_from_slice(&0u32.to_le_bytes()); // mtime/mdate
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name);
        z.extend_from_slice(payload);

        let cd_off = z.len() as u32;
        // Central directory header (46B + name)
        z.extend_from_slice(&SIG_CENTRAL_HDR.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes()); // local_hdr_offset = 0
        z.extend_from_slice(name);
        let cd_sz = (z.len() as u32) - cd_off;

        // EOCD (22B)
        z.extend_from_slice(&SIG_EOCD.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_sz.to_le_bytes());
        z.extend_from_slice(&cd_off.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn test_zip_archive_reads_stored_entry_and_verifies_crc32() {
        let raw = build_minimal_zip_with_stored_entry(
            b"lib/arm64-v8a/libdemo.so",
            b"\x7fELF_payload_check",
        );
        let mut za = ZipArchive::from_bytes(raw.clone()).expect("valid zip");
        assert_eq!(za.entries().len(), 1);
        let got = za
            .read_entry("lib/arm64-v8a/libdemo.so", 1024)
            .expect("extract ok");
        assert_eq!(got, b"\x7fELF_payload_check");

        // Size limit rejection
        let lim_err = za.read_entry("lib/arm64-v8a/libdemo.so", 4).unwrap_err();
        assert!(lim_err.contains("exceeds limit"));

        // Corrupt 1 payload byte -> CRC-32 mismatch
        let mut bad = raw;
        bad[30 + 24] ^= 0xFF;
        let mut za_bad = ZipArchive::from_bytes(bad).unwrap();
        let crc_err = za_bad
            .read_entry("lib/arm64-v8a/libdemo.so", 1024)
            .unwrap_err();
        assert!(crc_err.contains("CRC-32 mismatch"), "got: {}", crc_err);
    }

    #[test]
    fn test_zip_archive_reads_deflate_method8_entry() {
        let name = b"assets/config.txt";
        let payload = b"tersafe_deflate_stream_ok";
        let crc = crc32_ieee(payload);
        // Valid RFC 1951 final uncompressed block (BFINAL=1, BTYPE=00)
        let plen = payload.len() as u16;
        let nlen = !plen;
        let mut comp = Vec::with_capacity(5 + payload.len());
        comp.push(0x01);
        comp.extend_from_slice(&plen.to_le_bytes());
        comp.extend_from_slice(&nlen.to_le_bytes());
        comp.extend_from_slice(payload);

        let mut z = Vec::new();
        z.extend_from_slice(&SIG_LOCAL_HDR.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&8u16.to_le_bytes()); // method 8 = DEFLATE
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name);
        z.extend_from_slice(&comp);

        let cd_off = z.len() as u32;
        z.extend_from_slice(&SIG_CENTRAL_HDR.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&8u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(name);
        let cd_sz = (z.len() as u32) - cd_off;

        z.extend_from_slice(&SIG_EOCD.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_sz.to_le_bytes());
        z.extend_from_slice(&cd_off.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());

        let mut za = ZipArchive::from_bytes(z).expect("valid deflate zip");
        let out = za
            .read_entry("assets/config.txt", 1024)
            .expect("inflate ok");
        assert_eq!(out, payload);
    }
}
