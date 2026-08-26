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

/// Parse one `start-end perms offset dev inode [path]` header line. Shared by
/// maps, smaps, and smaps_rollup, which all use this format. Returns `None`
/// for anything else — notably smaps' indented `Key: value` lines, which must
/// be rejected on shape rather than by accident.
///
/// Address widths vary and must not be assumed fixed: the `[uprobes]` VMA is
/// `fffffffff000-1000000000000` — 12 hex digits, then 13.
pub fn parse_map_line(line: &str) -> Option<MemoryRegion> {
    let mut parts = line.splitn(6, ' ');
    let addr_part = parts.next()?;
    let perms_part = parts.next()?;
    let offset_part = parts.next()?;
    let _dev = parts.next()?;
    let _inode = parts.next()?;
    let pathname = parts.next().unwrap_or("").trim().to_owned();

    let (start_str, end_str) = addr_part.split_once('-')?;
    if start_str.is_empty()
        || end_str.is_empty()
        || !start_str.bytes().all(|b| b.is_ascii_hexdigit())
        || !end_str.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }

    let start = usize::from_str_radix(start_str, 16).ok()?;
    let end = usize::from_str_radix(end_str, 16).ok()?;
    let file_offset = usize::from_str_radix(offset_part, 16).ok()?;
    if start >= end {
        return None;
    }

    Some(MemoryRegion {
        addr_range: start..end,
        file_offset,
        perms: perms_part.to_owned(),
        pathname,
    })
}

pub fn parse_self_maps() -> io::Result<Vec<MemoryRegion>> {
    let content = fs::read_to_string("/proc/self/maps")?;
    Ok(content.lines().filter_map(parse_map_line).collect())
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

/// One `/proc/self/smaps` entry: a maps header line plus the per-mapping
/// accounting that follows it.
#[derive(Debug, Clone)]
pub struct SmapsEntry {
    pub region: MemoryRegion,
    pub anonymous_kb: u64,
    pub private_dirty_kb: u64,
    pub private_clean_kb: u64,
    pub vm_flags: Vec<String>,
}

/// Values are right-aligned with variable indent, so split on `:` and trim
/// rather than using fixed offsets. Every field carries a ` kB` suffix except
/// `THPeligible`, which is a bare integer.
fn parse_kb_value(value: &str) -> Option<u64> {
    value.trim().trim_end_matches(" kB").trim().parse().ok()
}

/// Entries have no blank line between them — a new header line ends the
/// previous entry.
pub fn parse_self_smaps() -> io::Result<Vec<SmapsEntry>> {
    Ok(parse_smaps_str(&fs::read_to_string("/proc/self/smaps")?))
}

pub fn parse_smaps_str(content: &str) -> Vec<SmapsEntry> {
    let mut entries: Vec<SmapsEntry> = Vec::new();

    for line in content.lines() {
        if let Some(region) = parse_map_line(line) {
            entries.push(SmapsEntry {
                region,
                anonymous_kb: 0,
                private_dirty_kb: 0,
                private_clean_kb: 0,
                vm_flags: Vec::new(),
            });
            continue;
        }

        let Some(entry) = entries.last_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "Anonymous" => entry.anonymous_kb = parse_kb_value(value).unwrap_or(0),
            "Private_Dirty" => entry.private_dirty_kb = parse_kb_value(value).unwrap_or(0),
            "Private_Clean" => entry.private_clean_kb = parse_kb_value(value).unwrap_or(0),
            "VmFlags" => {
                entry.vm_flags = value.split_whitespace().map(str::to_owned).collect();
            }
            _ => {}
        }
    }

    entries
}

/// `/proc/self/smaps_rollup` looks like aggregate counters, but its synthetic
/// `[rollup]` header leaks the highest mapped address — which jumps to the top
/// of the address space once the kernel installs the uprobe XOL area.
pub fn parse_smaps_rollup_range() -> io::Result<Option<Range<usize>>> {
    let content = fs::read_to_string("/proc/self/smaps_rollup")?;
    Ok(content
        .lines()
        .find_map(parse_map_line)
        .map(|r| r.addr_range))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Verbatim from during.txt — the uprobe XOL area. Exercises the 13-hex-digit
    // end address and the `--xp` (execute-only) permissions.
    const UPROBES_ENTRY: &str = "\
fffffffff000-1000000000000 --xp 00000000 00:00 0                         [uprobes]
Size:                  4 kB
Private_Clean:         4 kB
Private_Dirty:         0 kB
Anonymous:             0 kB
THPeligible:           0
VmFlags: ex me io dc de ";

    // Verbatim from during.txt — our own text mapping while probed.
    const PATCHED_TEXT_ENTRY: &str = "\
aaaabb690000-aaaabb73e000 r-xp 00000000 00:25 511069                     /home/test/workspace/dont-ebpf-me/target/release/dont-ebpf-me
Size:                696 kB
Private_Clean:       636 kB
Private_Dirty:         4 kB
Anonymous:             4 kB
THPeligible:           0
VmFlags: rd ex mr mw me ";

    #[test]
    fn parses_uprobes_vma_header_with_uneven_address_widths() {
        let r = parse_map_line(UPROBES_ENTRY.lines().next().unwrap()).expect("header");
        assert_eq!(r.addr_range, 0xfffffffff000..0x1000000000000);
        assert_eq!(r.perms, "--xp");
        assert_eq!(r.pathname, "[uprobes]");
        assert!(r.is_executable());
        assert!(!r.is_file_backed());
    }

    #[test]
    fn rejects_smaps_key_value_lines() {
        for line in ["Size:                  4 kB", "VmFlags: ex me io dc de ", ""] {
            assert!(parse_map_line(line).is_none(), "should reject {line:?}");
        }
    }

    #[test]
    fn parses_patched_text_accounting() {
        let entries = parse_smaps_str(PATCHED_TEXT_ENTRY);
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.anonymous_kb, 4);
        assert_eq!(e.private_dirty_kb, 4);
        assert_eq!(e.private_clean_kb, 636);
        assert_eq!(e.vm_flags, ["rd", "ex", "mr", "mw", "me"]);
        assert!(e.region.is_file_backed() && e.region.is_executable());
    }

    #[test]
    fn parses_multiple_entries_without_blank_line_separators() {
        let joined = format!("{PATCHED_TEXT_ENTRY}\n{UPROBES_ENTRY}");
        let entries = parse_smaps_str(&joined);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].anonymous_kb, 4);
        // Fields must not bleed across the entry boundary.
        assert_eq!(entries[1].anonymous_kb, 0);
        assert_eq!(entries[1].private_clean_kb, 4);
        assert_eq!(entries[1].region.pathname, "[uprobes]");
    }

    #[test]
    fn parses_rollup_header_before_and_after_probe() {
        let before = "aaaabb690000-ffffd1e8b000 ---p 00000000 00:00 0                          [rollup]";
        let after = "aaaabb690000-1000000000000 ---p 00000000 00:00 0                         [rollup]";
        assert_eq!(parse_map_line(before).unwrap().addr_range.end, 0xffffd1e8b000);
        assert_eq!(parse_map_line(after).unwrap().addr_range.end, 0x1000000000000);
    }
}
