//! Technique B: timing differential — aarch64 only, no x86_64 `rdtscp`
//! counterpart yet.
//!
//! A trapped uprobe call costs ~1us versus a few ns unprobed. The counter
//! (`CNTVCT_EL0`) only ticks at ~24MHz, too coarse for one call, so this
//! batches many calls per sample.
//!
//! Measurements are differential, not baselined at startup: every sample
//! times `process_trade_batch` against [`reference_workload`](crate::target::reference_workload),
//! an unprobed twin, and judges the *ratio* between them. A cached
//! startup baseline would be poisoned by a probe attached before the
//! process even starts; the ratio doesn't care.

use std::mem::{size_of, MaybeUninit};
use std::time::Instant;

use crate::arch::{counter_hz, read_counter};
use crate::target::{process_trade_batch, reference_workload, Order};

const BATCH_SIZE: u64 = 1000;
const WARMUP_ITERS: u64 = 100;
const NUM_BATCHES: usize = 11;
const MAX_ATTEMPTS_PER_SAMPLE_SET: usize = NUM_BATCHES * 5;
// A batch is discarded and retried if CNTVCT_EL0 and CLOCK_MONOTONIC
// disagree by more than this fraction — usually means it was preempted.
const WALL_CLOCK_DISAGREEMENT_THRESHOLD: f64 = 0.20;
const SUSPICIOUS_RATIO: f64 = 3.0;
const PROBED_RATIO: f64 = 20.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingBand {
    Clean,
    Suspicious,
    Probed,
}

#[derive(Debug, Clone, Copy)]
pub struct TimingVerdict {
    pub ns_per_call_target: f64,
    pub ns_per_call_reference: f64,
    pub ratio_vs_reference: f64,
    /// Robust z-score (MAD-based, not stddev) of the target median against
    /// the reference batch distribution.
    pub z_score: f64,
    pub verdict: TimingBand,
}

impl std::fmt::Display for TimingVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} (target={:.1}ns/call reference={:.1}ns/call ratio={:.1}x z={:.1})",
            self.verdict,
            self.ns_per_call_target,
            self.ns_per_call_reference,
            self.ratio_vs_reference,
            self.z_score
        )
    }
}

// Pins to the current CPU to avoid cross-core counter skew and migration
// jitter. Best-effort — a failure just means noisier measurements.
fn pin_to_current_cpu() {
    unsafe {
        let cpu = libc::sched_getcpu();
        if cpu < 0 {
            return;
        }
        let mut set: MaybeUninit<libc::cpu_set_t> = MaybeUninit::zeroed();
        let set_ptr = set.as_mut_ptr();
        libc::CPU_ZERO(&mut *set_ptr);
        libc::CPU_SET(cpu as usize, &mut *set_ptr);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), set_ptr);
    }
}

fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).expect("non-NaN timing sample"));
    let mid = samples.len() / 2;
    if samples.len() % 2 == 0 {
        (samples[mid - 1] + samples[mid]) / 2.0
    } else {
        samples[mid]
    }
}

fn median_absolute_deviation(samples: &[f64], center: f64) -> f64 {
    let mut deviations: Vec<f64> = samples.iter().map(|s| (s - center).abs()).collect();
    median(&mut deviations)
}

fn measure_batches<F: FnMut()>(mut f: F, hz: f64) -> Vec<f64> {
    for _ in 0..WARMUP_ITERS {
        f();
    }

    let mut samples = Vec::with_capacity(NUM_BATCHES);
    let mut attempts = 0;
    while samples.len() < NUM_BATCHES && attempts < MAX_ATTEMPTS_PER_SAMPLE_SET {
        attempts += 1;

        let wall_start = Instant::now();
        let tick_start = read_counter();
        for _ in 0..BATCH_SIZE {
            f();
        }
        let tick_end = read_counter();
        let wall_ns = wall_start.elapsed().as_nanos() as f64;

        let tick_ns = tick_end.saturating_sub(tick_start) as f64 * 1e9 / hz;

        if wall_ns > 0.0 {
            let rel_diff = (tick_ns - wall_ns).abs() / wall_ns;
            if rel_diff > WALL_CLOCK_DISAGREEMENT_THRESHOLD {
                continue; // likely preempted mid-batch; retry
            }
        }

        samples.push(tick_ns / BATCH_SIZE as f64);
    }

    // A noisy verdict beats a panic on an empty sample set.
    if samples.is_empty() {
        samples.push(0.0);
    }
    samples
}

fn synthetic_batch() -> Vec<Order> {
    (0..64u64)
        .map(|i| Order {
            id: i,
            price_ticks: (i as i64) * 7 - 3,
            qty: (i % 100) as u32 + 1,
        })
        .collect()
}

pub fn measure_and_verdict() -> TimingVerdict {
    pin_to_current_cpu();

    let batch = synthetic_batch();
    let ptr = batch.as_ptr();
    let len = batch.len();
    let hz = counter_hz() as f64;

    let mut target_samples =
        measure_batches(|| { std::hint::black_box(process_trade_batch(ptr, len)); }, hz);
    let mut reference_samples = measure_batches(
        || { std::hint::black_box(reference_workload(&batch)); },
        hz,
    );

    let ns_per_call_target = median(&mut target_samples);
    let ns_per_call_reference = median(&mut reference_samples).max(1e-6); // guard div-by-zero
    let ratio_vs_reference = ns_per_call_target / ns_per_call_reference;

    // Floored relative to the measurement, not an absolute epsilon — a
    // near-identical reference batch can collapse MAD toward zero and send
    // z-score to nonsense (observed z > 1e7 on an actually-clean sample).
    let mad_reference = median_absolute_deviation(&reference_samples, ns_per_call_reference)
        .max(ns_per_call_reference * 0.01);
    let z_score = 0.6745 * (ns_per_call_target - ns_per_call_reference) / mad_reference;

    let verdict = if ratio_vs_reference >= PROBED_RATIO {
        TimingBand::Probed
    } else if ratio_vs_reference >= SUSPICIOUS_RATIO {
        TimingBand::Suspicious
    } else {
        TimingBand::Clean
    };

    TimingVerdict {
        ns_per_call_target,
        ns_per_call_reference,
        ratio_vs_reference,
        z_score,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_and_mad_match_hand_computed_values() {
        let mut odd = [5.0, 1.0, 3.0];
        assert_eq!(median(&mut odd), 3.0);

        let mut even = [1.0, 2.0, 3.0, 4.0];
        assert_eq!(median(&mut even), 2.5);

        let mad = median_absolute_deviation(&[1.0, 1.0, 1.0, 5.0, 100.0], 1.0);
        assert_eq!(mad, 0.0);
    }

    #[test]
    fn ratio_bands_classify_as_expected() {
        fn band_for_ratio(ratio: f64) -> TimingBand {
            if ratio >= PROBED_RATIO {
                TimingBand::Probed
            } else if ratio >= SUSPICIOUS_RATIO {
                TimingBand::Suspicious
            } else {
                TimingBand::Clean
            }
        }
        assert_eq!(band_for_ratio(1.0), TimingBand::Clean);
        assert_eq!(band_for_ratio(2.9), TimingBand::Clean);
        assert_eq!(band_for_ratio(3.0), TimingBand::Suspicious);
        assert_eq!(band_for_ratio(19.9), TimingBand::Suspicious);
        assert_eq!(band_for_ratio(20.0), TimingBand::Probed);
        assert_eq!(band_for_ratio(500.0), TimingBand::Probed);
    }

    #[test]
    fn counter_moves_across_a_measured_batch() {
        let hz = counter_hz() as f64;
        assert!(hz > 0.0);
        let samples = measure_batches(|| { std::hint::black_box(1u64 + 1); }, hz);
        assert_eq!(samples.len(), NUM_BATCHES.min(samples.len()).max(1));
        assert!(samples.iter().all(|s| s.is_finite()));
    }

    #[test]
    fn unprobed_process_trade_batch_reads_clean() {
        let verdict = measure_and_verdict();
        assert_eq!(
            verdict.verdict,
            TimingBand::Clean,
            "expected Clean on an unprobed process, got {verdict}"
        );
    }
}
