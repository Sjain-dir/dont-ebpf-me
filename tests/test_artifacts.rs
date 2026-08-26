//! Runs the artifact detectors against real `/proc/self/smaps` captures taken
//! before, during, and after a live uprobe attach on the same process (PID
//! 59010, `starttime` 1271798 in all three).
//!
//! This is what proves the detectors actually fire — the in-process tests can
//! only show they stay quiet on an unprobed process.

use dont_ebpf_me::detect_artifacts::{find_patched_text, find_uprobes_vma, Class};
use dont_ebpf_me::maps::parse_smaps_str;

const BEFORE: &str = include_str!("fixtures/smaps_before.txt");
const DURING: &str = include_str!("fixtures/smaps_during.txt");
const AFTER: &str = include_str!("fixtures/smaps_after.txt");

#[test]
fn detects_nothing_before_the_probe_attaches() {
    let entries = parse_smaps_str(BEFORE);
    assert!(!entries.is_empty(), "fixture should parse");
    assert!(find_uprobes_vma(&entries).is_empty());
    assert!(find_patched_text(&entries).is_empty());
}

#[test]
fn detects_both_signals_while_the_probe_is_attached() {
    let entries = parse_smaps_str(DURING);

    let vma = find_uprobes_vma(&entries);
    assert_eq!(vma.len(), 1, "expected the XOL area, got {vma:?}");
    assert_eq!(vma[0].class, Class::Sticky);
    assert!(vma[0].detail.contains("0xfffffffff000"), "{}", vma[0].detail);

    let text = find_patched_text(&entries);
    assert_eq!(text.len(), 1, "expected one patched mapping, got {text:?}");
    assert_eq!(text[0].class, Class::Live);
    assert!(text[0].detail.contains("dont-ebpf-me"), "{}", text[0].detail);
    assert!(text[0].detail.contains("anon=4kB"), "{}", text[0].detail);
    assert!(text[0].detail.contains("1 page(s)"), "{}", text[0].detail);
}

/// The core finding: the two signals behave differently on detach. The XOL
/// area is never torn down, but the COW'd text page is handed back and the
/// mapping re-shares the page cache.
#[test]
fn after_detach_the_vma_persists_but_the_patched_text_clears() {
    let entries = parse_smaps_str(AFTER);

    let vma = find_uprobes_vma(&entries);
    assert_eq!(
        vma.len(),
        1,
        "sticky: XOL area should survive detach, got {vma:?}"
    );

    let text = find_patched_text(&entries);
    assert!(
        text.is_empty(),
        "live: patched text should clear on detach, got {text:?}"
    );
}

/// Guards the fix for a false positive found during development: a freshly
/// linked binary reports a large `Private_Dirty` with `Anonymous: 0` because
/// its pages are still dirty in the page cache. Only `Anonymous` tracks the
/// COW break, so only `Anonymous` may trigger.
#[test]
fn dirty_pages_without_anonymous_pages_are_not_a_detection() {
    let entry = "\
aaaabb690000-aaaabb73e000 r-xp 00000000 00:25 511069                     /tmp/freshly-linked
Size:                696 kB
Private_Clean:         0 kB
Private_Dirty:       768 kB
Anonymous:             0 kB
VmFlags: rd ex mr mw me ";
    let entries = parse_smaps_str(entry);
    assert_eq!(entries[0].private_dirty_kb, 768);
    assert!(find_patched_text(&entries).is_empty());
}
