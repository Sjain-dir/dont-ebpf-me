//! `/proc/self/maps` + `/proc/self/mem` plumbing.

use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub addr_range: Range<usize>,
    pub file_offset: usize,
    pub perms: String,
    pub pathname: String,
}

impl MemoryRegion {
    pub fn is_executable(&self) -> bool {
        self.perms.contains('x')
    }

    /// False for anonymous mappings and pseudo-paths like `[stack]`,
    /// `[vdso]` — nothing to diff those against on disk.
    pub fn is_file_backed(&self) -> bool {
        !self.pathname.is_empty() && !self.pathname.starts_with('[')
    }
}

pub fn parse_self_maps() -> io::Result<Vec<MemoryRegion>> {
    let content = fs::read_to_string("/proc/self/maps")?;
    let mut regions = Vec::new();

    for line in content.lines() {
        let mut parts = line.splitn(6, ' ');
        let addr_part = parts.next().unwrap_or("");
        let perms_part = parts.next().unwrap_or("");
        let offset_part = parts.next().unwrap_or("");
        let _dev = parts.next();
        let _inode = parts.next();
        let pathname = parts.next().unwrap_or("").trim().to_owned();

        let (start_str, end_str) = match addr_part.split_once('-') {
            Some(pair) => pair,
            None => continue,
        };
        let start = usize::from_str_radix(start_str, 16).unwrap_or(0);
        let end = usize::from_str_radix(end_str, 16).unwrap_or(0);
        let file_offset = usize::from_str_radix(offset_part, 16).unwrap_or(0);

        if start >= end {
            continue;
        }

        regions.push(MemoryRegion {
            addr_range: start..end,
            file_offset,
            perms: perms_part.to_owned(),
            pathname,
        });
    }

    Ok(regions)
}

pub fn executable_regions() -> io::Result<Vec<MemoryRegion>> {
    Ok(parse_self_maps()?
        .into_iter()
        .filter(MemoryRegion::is_executable)
        .collect())
}

pub fn self_exe_path() -> io::Result<PathBuf> {
    fs::read_link("/proc/self/exe")
}

/// PIE-aware: resolves via the containing region's own file offset rather
/// than assuming load bias 0.
pub fn resolve_address(addr: usize) -> io::Result<(MemoryRegion, usize)> {
    let region = parse_self_maps()?
        .into_iter()
        .find(|r| r.addr_range.contains(&addr))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "address not mapped"))?;
    let file_offset = addr - region.addr_range.start + region.file_offset;
    Ok((region, file_offset))
}

pub fn read_process_memory(addr_range: &Range<usize>) -> io::Result<Vec<u8>> {
    let len = addr_range.end - addr_range.start;
    let mut file = fs::File::open("/proc/self/mem")?;
    file.seek(SeekFrom::Start(addr_range.start as u64))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// The clean on-disk baseline a live memory read gets diffed against. Short
/// reads are zero-padded to match what the kernel maps past EOF.
pub fn read_disk_bytes(path: &Path, file_offset: usize, len: usize) -> io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    file.seek(SeekFrom::Start(file_offset as u64))?;
    let mut buf = vec![0u8; len];
    let n = file.read(&mut buf)?;
    for b in &mut buf[n..] {
        *b = 0;
    }
    Ok(buf)
}
