//! Demo entry point: a mock trading engine calling `process_trade_batch`
//! in a loop, watched by one detection technique at a time (`--technique`).

use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};

use dont_ebpf_me::detect_opcode;
use dont_ebpf_me::target::{process_trade_batch, reference_workload, Order};

#[cfg(target_arch = "aarch64")]
use dont_ebpf_me::detect_timing;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Technique {
    /// In-memory opcode signature scan.
    Opcode,
    /// RDTSC/CNTVCT timing differential (aarch64 only).
    Timing,
}

#[derive(Parser)]
struct Args {
    /// Which detection technique to run.
    #[arg(long, value_enum, default_value_t = Technique::Opcode)]
    technique: Technique,

    /// How often to run the check, in milliseconds.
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

fn report_opcode() {
    let hits = detect_opcode::scan_all_regions();
    if hits.is_empty() {
        println!("[opcode] CLEAN");
    } else {
        println!("[opcode] PROBE DETECTED ({} hit(s)):", hits.len());
        for hit in &hits {
            println!("  {hit}");
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn report_timing() {
    println!("[timing] {}", detect_timing::measure_and_verdict());
}

fn main() {
    let args = Args::parse();

    #[cfg(not(target_arch = "aarch64"))]
    if args.technique == Technique::Timing {
        eprintln!("error: --technique timing is aarch64-only in this build");
        std::process::exit(1);
    }

    println!("dont-ebpf-me: trading engine demo — technique: {:?}", args.technique);

    let interval = Duration::from_millis(args.interval_ms);
    let mut next_report = Instant::now();

    let mut tick: u64 = 0;
    loop {
        let batch = make_batch(tick, 64);

        let hot = process_trade_batch(batch.as_ptr(), batch.len());
        let baseline = reference_workload(&batch);
        debug_assert_eq!(hot, baseline);
        tick = tick.wrapping_add(1);

        if Instant::now() >= next_report {
            match args.technique {
                Technique::Opcode => report_opcode(),
                #[cfg(target_arch = "aarch64")]
                Technique::Timing => report_timing(),
                #[cfg(not(target_arch = "aarch64"))]
                Technique::Timing => unreachable!("guarded above"),
            }
            next_report = Instant::now() + interval;
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}
