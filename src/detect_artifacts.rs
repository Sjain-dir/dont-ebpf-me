//! Technique C: uprobe side effects visible in `/proc/self`.
//!
//! Four independent signals, splitting into two classes — verified against
//! before/during/after captures of a real attach:
//!
//! - **Sticky** ([`uprobes_vma`], [`vm_counters`]) answer *"was a probe ever
//!   attached to this process?"* The kernel never tears down the XOL area, so
//!   these never return to clean — they catch a probe that attached, harvested,
//!   and detached, which the opcode and timing techniques both miss.
//! - **Live** ([`patched_text`], and the `RssAnon` half of the counters) answer
//!   *"is a probe attached right now?"* The COW'd text page is handed back on
//!   detach and the mapping re-shares the page cache, so these track attach and
//!   detach the way the opcode scan does.
//!
//! Unlike the opcode scan, all of this reads `/proc` — a channel an attacker
//! with root can filter or shadow. These corroborate the in-process techniques
//! rather than replacing them.

use std::fmt;
use std::io;

use crate::maps;
use crate::procfs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Never clears — reports that a probe was attached at some point.
    Sticky,
    /// Tracks current state — clears when the probe detaches.
    Live,
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Class::Sticky => write!(f, "sticky"),
            Class::Live => write!(f, "live"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub class: Class,
    pub detail: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}) {}", self.class, self.detail)
    }
}

/// The execute-out-of-line page the kernel installs the first time a uprobe
/// fires. Matched by name, with two fallbacks for a stripped name that a
/// survey of 292 live processes found zero instances of: execute-only
/// permissions, and the XOL area's distinctive `VmFlags`.
pub fn uprobes_vma() -> Vec<Finding> {
    match maps::parse_self_smaps() {
        Ok(entries) => find_uprobes_vma(&entries),
        Err(e) => {
            eprintln!("[detect_artifacts] could not read /proc/self/smaps: {e}");
            Vec::new()
        }
    }
}

pub fn find_uprobes_vma(entries: &[maps::SmapsEntry]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in entries {
        let r = &entry.region;
        let by_name = r.pathname == "[uprobes]";
        let exec_only = r.perms.contains('x') && !r.perms.contains('r');
        let by_flags = entry.vm_flags.iter().any(|f| f == "io")
            && entry.vm_flags.iter().any(|f| f == "dc")
            && entry.vm_flags.iter().any(|f| f == "ex");

        if !(by_name || exec_only || by_flags) {
            continue;
        }
        let how = if by_name {
            "named [uprobes]"
        } else if exec_only {
            "execute-only mapping"
        } else {
            "XOL VmFlags signature"
        };
        findings.push(Finding {
            class: Class::Sticky,
            detail: format!(
                "uprobe XOL area at 0x{:x}-0x{:x} {} ({how})",
                r.addr_range.start, r.addr_range.end, r.perms
            ),
        });
    }
    findings
}

/// A file-backed executable mapping cannot hold anonymous pages unless someone
/// broke COW and patched the text — which is exactly what the kernel does to
/// write a breakpoint. Counts the patched pages in 4 kB steps.
///
/// Keys strictly off `Anonymous`, never `Private_Dirty`. A freshly linked
/// binary whose pages are still dirty in the page cache reports a large
/// `Private_Dirty` with `Anonymous: 0` — measured at 768 kB on this project's
/// own test binary — so triggering on dirty pages false-positives on every
/// just-built executable. `Anonymous` is the field that actually tracks the
/// COW break, and it is the one that returns to 0 on detach.
pub fn patched_text() -> Vec<Finding> {
    match maps::parse_self_smaps() {
        Ok(entries) => find_patched_text(&entries),
        Err(e) => {
            eprintln!("[detect_artifacts] could not read /proc/self/smaps: {e}");
            Vec::new()
        }
    }
}

pub fn find_patched_text(entries: &[maps::SmapsEntry]) -> Vec<Finding> {
    entries
        .iter()
        .filter(|e| e.region.is_file_backed() && e.region.is_executable())
        .filter(|e| e.anonymous_kb > 0)
        .map(|e| Finding {
            class: Class::Live,
            detail: format!(
                "{} {} anon={}kB dirty={}kB ({} page(s) patched)",
                e.region.pathname,
                e.region.perms,
                e.anonymous_kb,
                e.private_dirty_kb,
                e.anonymous_kb / 4,
            ),
        })
        .collect()
}

/// Startup snapshot for the two detectors that can only report deltas.
///
/// This carries the weakness `detect_timing.rs` was built to avoid: if a probe
/// was already attached before the process started, the baseline is poisoned
/// and the delta reads clean. Corroborating signals only.
#[derive(Debug, Clone)]
pub struct Baseline {
    vm_size_kb: u64,
    vm_pte_kb: u64,
    rollup_end: usize,
    involuntary_switches: f64,
    util_avg: f64,
}

impl Baseline {
    pub fn capture() -> io::Result<Self> {
        Ok(Self {
            vm_size_kb: procfs::status_kb("VmSize")?.unwrap_or(0),
            vm_pte_kb: procfs::status_kb("VmPTE")?.unwrap_or(0),
            rollup_end: maps::parse_smaps_rollup_range()?
                .map(|r| r.end)
                .unwrap_or(0),
            involuntary_switches: procfs::sched_field("nr_involuntary_switches")?.unwrap_or(0.0),
            util_avg: procfs::sched_field("se.avg.util_avg")?.unwrap_or(0.0),
        })
    }
}

/// Address-space growth from the extra XOL page, including the page-table
/// chain it forces at the top of the address space.
///
/// Triggers only on the `smaps_rollup` range end moving. Raw `VmSize`/`VmPTE`
/// deltas are reported alongside but deliberately do **not** trigger on their
/// own: both drift under ordinary allocation (VmSize by ~1 MB and VmPTE by a
/// page, measured on an idle shell loop), so a startup-baseline comparison on
/// them fires constantly. `notes.md`'s clean +4 kB reading came from a process
/// asleep in `clock_nanosleep`, not from steady-state work. The range end is
/// the part of this signal that is actually specific to the XOL mapping.
pub fn vm_counters(base: &Baseline) -> Vec<Finding> {
    let Ok(Some(range)) = maps::parse_smaps_rollup_range() else {
        return Vec::new();
    };
    if range.end <= base.rollup_end {
        return Vec::new();
    }

    let vm_size = procfs::status_kb("VmSize").ok().flatten().unwrap_or(0);
    let vm_pte = procfs::status_kb("VmPTE").ok().flatten().unwrap_or(0);
    vec![Finding {
        class: Class::Sticky,
        detail: format!(
            "smaps_rollup range end moved 0x{:x} -> 0x{:x} (VmSize {:+}kB, VmPTE {:+}kB vs startup)",
            base.rollup_end,
            range.end,
            vm_size as i64 - base.vm_size_kb as i64,
            vm_pte as i64 - base.vm_pte_kb as i64,
        ),
    }]
}

/// A uprobe handler runs in the traced task's own context, so its cost is
/// billed to us and shows up as scheduler pressure. The noisiest signal here
/// by far — `detect_timing.rs` measures the same overhead directly, without
/// needing `/proc` at all.
pub fn sched_pressure(base: &Baseline) -> Vec<Finding> {
    let switches = procfs::sched_field("nr_involuntary_switches")
        .ok()
        .flatten()
        .unwrap_or(0.0);
    let util = procfs::sched_field("se.avg.util_avg")
        .ok()
        .flatten()
        .unwrap_or(0.0);

    let switch_delta = switches - base.involuntary_switches;
    // Thresholds are deliberately loose: this is a corroborating hint, not a
    // verdict. An idle sleeper should barely be preempted at all.
    if switch_delta > 500.0 || util > base.util_avg + 100.0 {
        return vec![Finding {
            class: Class::Live,
            detail: format!(
                "involuntary switches +{switch_delta:.0}, util_avg {util:.0} (baseline {:.0})",
                base.util_avg
            ),
        }];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unprobed_process_has_no_uprobes_vma() {
        let findings = uprobes_vma();
        assert!(
            findings.is_empty(),
            "expected no XOL area in an unprobed process, got: {findings:?}"
        );
    }

    #[test]
    fn unprobed_process_has_no_patched_text() {
        let findings = patched_text();
        assert!(
            findings.is_empty(),
            "expected no patched text in an unprobed process, got: {findings:?}"
        );
    }

    #[test]
    fn baseline_captures_and_reads_clean_against_itself() {
        let base = Baseline::capture().expect("capture baseline");
        assert!(base.vm_size_kb > 0, "VmSize should be non-zero");
        // Compared against a baseline taken moments ago, nothing should have grown.
        assert!(vm_counters(&base).is_empty());
        assert!(sched_pressure(&base).is_empty());
    }

    #[test]
    fn class_labels_render_for_output() {
        assert_eq!(Class::Sticky.to_string(), "sticky");
        assert_eq!(Class::Live.to_string(), "live");
    }
}
