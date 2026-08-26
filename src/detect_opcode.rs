//! Technique A: in-memory opcode signature scanning.
//!
//! A uprobe patches the target instruction with a breakpoint opcode. This
//! diffs live memory against the clean bytes on disk, rather than
//! byte-matching the opcode alone — needed on x86, where `0xCC` can appear
//! legitimately as an immediate or displacement byte.
//!
//! Two tiers: [`PrologueCheck`] is a cached, syscall-free memcmp of just
//! `process_trade_batch`'s prologue, cheap enough for the hot path.
//! [`scan_all_regions`] diffs every file-backed executable mapping in the
//! process against its backing file — slower, catches probes anywhere
//! (libc, libssl, ...), not just the main binary.
//!
//! A uretprobe patches the return address on the stack, not the callee's
//! text, so it leaves no footprint here at the return site — but it still
//! requires an entry uprobe, which this does catch.

use std::path::{Path, PathBuf};

use crate::arch::{self, Attribution};
use crate::maps::{self, MemoryRegion};
use crate::symbols;
use crate::target::process_trade_batch;

#[derive(Debug, Clone)]
pub struct OpcodeHit {
    pub vaddr: usize,
    pub file_offset: usize,
    pub module: String,
    pub insn_bytes: Vec<u8>,
    pub attribution: Attribution,
    pub nearest_symbol: Option<(String, u64)>,
}

impl std::fmt::Display for OpcodeHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sym = match &self.nearest_symbol {
            Some((name, 0)) => name.clone(),
            Some((name, off)) => format!("{name}+0x{off:x}"),
            None => format!("0x{:x}", self.file_offset),
        };
        write!(
            f,
            "{:?} in {} @ {sym} (vaddr 0x{:x})",
            self.attribution, self.module, self.vaddr
        )
    }
}

/// Diff a memory window against its on-disk baseline; shared by both tiers.
fn diff_scan(
    mem: &[u8],
    disk: &[u8],
    region_start_vaddr: usize,
    region_start_file_offset: usize,
    module: &str,
    exe_for_symbols: &Path,
) -> Vec<OpcodeHit> {
    let pat = arch::UPROBE_SWBP;
    let stride = arch::INSN_STRIDE;
    let len = mem.len().min(disk.len());
    let mut hits = Vec::new();

    let mut pos = 0;
    while pos + pat.len() <= len {
        if &mem[pos..pos + pat.len()] == pat && &disk[pos..pos + pat.len()] != pat {
            let vaddr = region_start_vaddr + pos;
            let file_offset = region_start_file_offset + pos;
            let insn_bytes = mem[pos..pos + pat.len()].to_vec();
            let attribution = arch::attribute(&insn_bytes);
            let nearest_symbol = symbols::resolve_nearest_symbol(exe_for_symbols, file_offset as u64);
            hits.push(OpcodeHit {
                vaddr,
                file_offset,
                module: module.to_string(),
                insn_bytes,
                attribution,
                nearest_symbol,
            });
        }
        pos += stride;
    }
    hits
}

pub struct PrologueCheck {
    addr: usize,
    file_offset: usize,
    exe_path: PathBuf,
    clean_bytes: Vec<u8>,
}

impl PrologueCheck {
    const WINDOW: usize = 16;

    pub fn for_process_trade_batch() -> std::io::Result<Self> {
        let addr = process_trade_batch as *const () as usize;
        let exe_path = maps::self_exe_path()?;
        let (_region, file_offset) = maps::resolve_address(addr)?;
        let clean_bytes = maps::read_disk_bytes(&exe_path, file_offset, Self::WINDOW)?;
        Ok(Self {
            addr,
            file_offset,
            exe_path,
            clean_bytes,
        })
    }

    pub fn check(&self) -> Option<OpcodeHit> {
        // SAFETY: `self.addr` points into this process's own live, mapped
        // text, resolved from process_trade_batch at construction time.
        let live =
            unsafe { std::slice::from_raw_parts(self.addr as *const u8, self.clean_bytes.len()) };
        if live == self.clean_bytes.as_slice() {
            return None;
        }
        diff_scan(
            live,
            &self.clean_bytes,
            self.addr,
            self.file_offset,
            "self",
            &self.exe_path,
        )
        .into_iter()
        .next()
    }
}

pub fn scan_all_regions() -> Vec<OpcodeHit> {
    let regions = match maps::executable_regions() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[detect_opcode] could not read /proc/self/maps: {e}");
            return Vec::new();
        }
    };

    let mut hits = Vec::new();
    for region in &regions {
        if !region.is_file_backed() {
            continue; // anonymous / [stack] / [uprobes] / etc — nothing on disk to diff
        }
        let path = PathBuf::from(&region.pathname);
        if !path.is_file() {
            continue;
        }
        hits.extend(scan_region(region, &path));
    }
    hits
}

fn scan_region(region: &MemoryRegion, path: &Path) -> Vec<OpcodeHit> {
    let len = region.addr_range.end - region.addr_range.start;

    let mem_bytes = match maps::read_process_memory(&region.addr_range) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "[detect_opcode] could not read memory {:x?} ({}): {e}",
                region.addr_range, region.pathname
            );
            return Vec::new();
        }
    };
    let disk_bytes = match maps::read_disk_bytes(path, region.file_offset, len) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "[detect_opcode] could not read disk bytes {} @ 0x{:x}: {e}",
                path.display(),
                region.file_offset
            );
            return Vec::new();
        }
    };

    diff_scan(
        &mem_bytes,
        &disk_bytes,
        region.addr_range.start,
        region.file_offset,
        &region.pathname,
        path,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_scan_catches_synthetic_breakpoint() {
        let mut disk = vec![0x90u8; 64]; // arbitrary non-breakpoint filler
        let mut mem = disk.clone();
        let patch_pos = 32usize;
        mem[patch_pos..patch_pos + arch::UPROBE_SWBP.len()].copy_from_slice(arch::UPROBE_SWBP);

        let exe = std::env::current_exe().unwrap();
        let hits = diff_scan(&mem, &disk, 0x1000, 0x1000, "test", &exe);

        assert_eq!(hits.len(), 1, "expected exactly one synthetic hit");
        assert_eq!(hits[0].vaddr, 0x1000 + patch_pos);
        assert_eq!(hits[0].insn_bytes, arch::UPROBE_SWBP);

        #[cfg(target_arch = "aarch64")]
        assert_eq!(hits[0].attribution, Attribution::Uprobe);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(hits[0].attribution, Attribution::Ambiguous);

        disk.copy_from_slice(&mem);
        assert!(diff_scan(&mem, &disk, 0x1000, 0x1000, "test", &exe).is_empty());
    }

    #[test]
    fn prologue_check_is_clean_on_a_freshly_built_binary() {
        let check = PrologueCheck::for_process_trade_batch().expect("resolve process_trade_batch");
        assert!(
            check.check().is_none(),
            "expected no breakpoint in a freshly built, unprobed binary"
        );
    }

    #[test]
    fn scan_all_regions_is_clean_and_crash_free_on_a_real_process() {
        let hits = scan_all_regions();
        assert!(
            hits.is_empty(),
            "expected zero breakpoints scanning our own unprobed process, found: {hits:?}"
        );
    }
}
