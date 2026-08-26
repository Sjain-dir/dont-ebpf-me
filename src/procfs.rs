//! Readers for the `/proc/self` counter files used by the artifact detectors.

use std::fs;
use std::io;

/// A `Key:\tvalue kB` line from `/proc/self/status`.
pub fn status_kb(key: &str) -> io::Result<Option<u64>> {
    let content = fs::read_to_string("/proc/self/status")?;
    Ok(parse_status_kb(&content, key))
}

fn parse_status_kb(content: &str, key: &str) -> Option<u64> {
    for line in content.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim() == key {
            return v.trim().trim_end_matches("kB").trim().parse().ok();
        }
    }
    None
}

/// The seven page counts in `/proc/self/statm`.
pub fn statm() -> io::Result<Vec<u64>> {
    let content = fs::read_to_string("/proc/self/statm")?;
    Ok(content
        .split_whitespace()
        .filter_map(|f| f.parse().ok())
        .collect())
}

/// Field 10 (`min_flt`) of `/proc/self/stat`.
///
/// Fields are indexed from after the last `)`, never by a naive whitespace
/// split: field 2 is the executable name in parentheses and may itself contain
/// spaces and parentheses.
pub fn min_flt() -> io::Result<Option<u64>> {
    let content = fs::read_to_string("/proc/self/stat")?;
    Ok(parse_stat_field(&content, 10))
}

fn parse_stat_field(content: &str, one_based_field: usize) -> Option<u64> {
    let after_comm = &content[content.rfind(')')? + 1..];
    // The field after `)` is field 3 (state), so field N is at index N - 3.
    after_comm
        .split_whitespace()
        .nth(one_based_field.checked_sub(3)?)?
        .parse()
        .ok()
}

/// A `key : value` line from `/proc/self/sched`. Values may be integral or
/// fractional, so everything comes back as `f64`.
pub fn sched_field(key: &str) -> io::Result<Option<f64>> {
    let content = fs::read_to_string("/proc/self/sched")?;
    Ok(parse_sched_field(&content, key))
}

fn parse_sched_field(content: &str, key: &str) -> Option<f64> {
    for line in content.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim() == key {
            return v.trim().parse().ok();
        }
    }
    None
}

/// `/proc/self/schedstat`: time on cpu, time waiting, timeslices run.
pub fn schedstat() -> io::Result<Vec<u64>> {
    let content = fs::read_to_string("/proc/self/schedstat")?;
    Ok(content
        .split_whitespace()
        .filter_map(|f| f.parse().ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_values_tolerate_tab_separators() {
        let content = "VmSize:\t 1297920 kB\nVmPTE:\t     124 kB\nThreads:\t1\n";
        assert_eq!(parse_status_kb(content, "VmSize"), Some(1297920));
        assert_eq!(parse_status_kb(content, "VmPTE"), Some(124));
        assert_eq!(parse_status_kb(content, "Nope"), None);
    }

    #[test]
    fn stat_fields_survive_a_comm_containing_spaces_and_parens() {
        // Field 2 is `(weird ) name)` — a naive split would misalign everything
        // and read the wrong field for min_flt.
        let content = "1234 (weird ) name) S 1 1 1 0 -1 4194304 141 0 1 0 512 725";
        assert_eq!(parse_stat_field(content, 10), Some(141), "min_flt");
        // Field 3 is the state character, not a number.
        assert_eq!(parse_stat_field(content, 3), None);
    }

    #[test]
    fn stat_min_flt_matches_a_real_capture_line() {
        // Verbatim from after.txt.
        let content = "59010 (dont-ebpf-me) S 58954 59010 58954 34823 59010 4194304 141 0 1 0 512 725 0 0 20 0 1 0 1271798 3624960 493";
        assert_eq!(parse_stat_field(content, 10), Some(141));
    }

    #[test]
    fn sched_fields_parse_integral_and_fractional_values() {
        let content = "\
se.sum_exec_runtime                          :             6.913584
nr_involuntary_switches                      :                    0
se.avg.util_avg                              :                  520
";
        assert_eq!(parse_sched_field(content, "nr_involuntary_switches"), Some(0.0));
        assert_eq!(parse_sched_field(content, "se.avg.util_avg"), Some(520.0));
        assert_eq!(
            parse_sched_field(content, "se.sum_exec_runtime"),
            Some(6.913584)
        );
    }

    #[test]
    fn reads_live_procfs_without_erroring() {
        assert!(status_kb("VmSize").unwrap().is_some());
        assert_eq!(statm().unwrap().len(), 7);
        assert!(min_flt().unwrap().is_some());
        assert!(sched_field("nr_involuntary_switches").unwrap().is_some());
        assert_eq!(schedstat().unwrap().len(), 3);
    }
}
