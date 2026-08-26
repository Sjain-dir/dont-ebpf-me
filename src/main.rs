//! Demo entry point: a mock trading engine calling `process_trade_batch`
//! in a loop, watched by whichever detectors are selected via `--technique`.

use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};

use dont_ebpf_me::detect_artifacts::{self, Baseline};
use dont_ebpf_me::detect_opcode;
use dont_ebpf_me::target::{process_trade_batch, reference_workload, Order};

#[cfg(target_arch = "aarch64")]
use dont_ebpf_me::detect_timing;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Detector {
    /// In-memory opcode signature scan.
    Opcode,
    /// CNTVCT timing differential (aarch64 only).
    Timing,
    /// The [uprobes] XOL area — never clears once a probe has fired.
    UprobesVma,
    /// Anonymous pages in our own file-backed text — clears on detach.
    PatchedText,
    /// Address-space growth vs. a startup baseline.
    VmCounters,
    /// Scheduler pressure vs. a startup baseline (noisy).
    Sched,
}

impl Detector {
    const ALL: [Detector; 6] = [
        Detector::Opcode,
        Detector::Timing,
        Detector::UprobesVma,
        Detector::PatchedText,
        Detector::VmCounters,
        Detector::Sched,
    ];

    fn label(self) -> &'static str {
        match self {
            Detector::Opcode => "opcode",
            Detector::Timing => "timing",
            Detector::UprobesVma => "uprobes-vma",
            Detector::PatchedText => "patched-text",
            Detector::VmCounters => "vm-counters",
            Detector::Sched => "sched",
        }
    }
}

#[derive(Parser)]
struct Args {
    /// Detectors to run, comma-separated.
    #[arg(long, value_enum, value_delimiter = ',', default_value = "opcode")]
    technique: Vec<Detector>,

    /// Run every detector.
    #[arg(long)]
    all: bool,

    /// How often to run the checks, in milliseconds.
    #[arg(long, default_value_t = 500)]
    interval_ms: u64,
}

fn make_batch(seed: u64, len: usize) -> Vec<Order> {
    (0..len as u64)
        .map(|i| Order {
            id: seed.wrapping_add(i),
            price_ticks: (i as i64) * 7 - 3,
            qty: (i % 100) as u32 + 1,
        })
        .collect()
}

fn report(label: &str, findings: &[detect_artifacts::Finding]) {
    if findings.is_empty() {
        println!("[{label:<13}] CLEAN");
    } else {
        for f in findings {
            println!("[{label:<13}] DETECTED {f}");
        }
    }
}

fn report_opcode() {
    let hits = detect_opcode::scan_all_regions();
    if hits.is_empty() {
        println!("[{:<13}] CLEAN", "opcode");
    } else {
        for hit in &hits {
            println!("[{:<13}] DETECTED {hit}", "opcode");
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn report_timing() {
    println!("[{:<13}] {}", "timing", detect_timing::measure_and_verdict());
}

fn run(detector: Detector, baseline: &Baseline) {
    match detector {
        Detector::Opcode => report_opcode(),
        #[cfg(target_arch = "aarch64")]
        Detector::Timing => report_timing(),
        #[cfg(not(target_arch = "aarch64"))]
        Detector::Timing => unreachable!("filtered out at startup"),
        Detector::UprobesVma => report(detector.label(), &detect_artifacts::uprobes_vma()),
        Detector::PatchedText => report(detector.label(), &detect_artifacts::patched_text()),
        Detector::VmCounters => report(detector.label(), &detect_artifacts::vm_counters(baseline)),
        Detector::Sched => report(detector.label(), &detect_artifacts::sched_pressure(baseline)),
    }
}

fn main() {
    let args = Args::parse();

    let mut detectors: Vec<Detector> = if args.all {
        Detector::ALL.to_vec()
    } else {
        args.technique.clone()
    };
    detectors.dedup();

    #[cfg(not(target_arch = "aarch64"))]
    {
        let before = detectors.len();
        detectors.retain(|d| *d != Detector::Timing);
        if detectors.len() != before {
            eprintln!("note: skipping `timing`, which is aarch64-only in this build");
        }
    }

    if detectors.is_empty() {
        eprintln!("error: no detectors selected");
        std::process::exit(1);
    }

    let baseline = Baseline::capture().expect("capture /proc baseline at startup");

    let labels: Vec<&str> = detectors.iter().map(|d| d.label()).collect();
    println!("dont-ebpf-me: trading engine demo — detectors: {}", labels.join(", "));

    let interval = Duration::from_millis(args.interval_ms);
    let mut next_report = Instant::now();

    let mut tick: u64 = 0;
    loop {
        let batch = make_batch(tick, 64);

        let hot = process_trade_batch(batch.as_ptr(), batch.len());
        let baseline_result = reference_workload(&batch);
        debug_assert_eq!(hot, baseline_result);
        tick = tick.wrapping_add(1);

        if Instant::now() >= next_report {
            for d in &detectors {
                run(*d, &baseline);
            }
            next_report = Instant::now() + interval;
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}
