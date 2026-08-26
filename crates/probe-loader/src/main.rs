//! Attaches a uprobe/uretprobe to a named symbol in a target binary and
//! streams hit events to stdout.

use std::mem::size_of;
use std::mem::MaybeUninit;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{RingBufferBuilder, UprobeOpts};

mod probe {
    include!(concat!(env!("OUT_DIR"), "/probe.skel.rs"));
}
use probe::ProbeSkelBuilder;

/// Mirrors `struct trade_batch_event` in probe.bpf.c field-for-field.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TradeBatchEvent {
    pid_tgid: u64,
    orders_ptr: u64,
    len: u64,
    ret_val: u64,
    is_return: u8,
}

#[derive(Parser)]
struct Args {
    /// Path to the target binary.
    #[arg(long)]
    binary: PathBuf,

    /// Symbol to probe.
    #[arg(long, default_value = "process_trade_batch")]
    symbol: String,

    /// Process to attach to, or -1 for every process mapping this binary.
    #[arg(long, default_value_t = -1)]
    pid: i32,

    /// Also attach a uretprobe to observe the return value.
    #[arg(long)]
    uretprobe: bool,
}

fn handle_event(data: &[u8]) -> i32 {
    if data.len() < size_of::<TradeBatchEvent>() {
        eprintln!(
            "[probe-loader] short ring buffer sample ({} < {} bytes), dropping",
            data.len(),
            size_of::<TradeBatchEvent>()
        );
        return 0;
    }
    // SAFETY: length checked above; layout matches the BPF-side struct.
    let ev = unsafe { std::ptr::read_unaligned(data.as_ptr() as *const TradeBatchEvent) };
    let pid = ev.pid_tgid >> 32;
    if ev.is_return != 0 {
        println!("[uretprobe] pid={pid} ret=0x{:x}", ev.ret_val);
    } else {
        println!(
            "[uprobe]    pid={pid} orders_ptr=0x{:x} len={}",
            ev.orders_ptr, ev.len
        );
    }
    0
}

fn main() -> Result<()> {
    let args = Args::parse();

    let binary = std::fs::canonicalize(&args.binary)
        .with_context(|| format!("binary not found: {}", args.binary.display()))?;

    let skel_builder = ProbeSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let open_skel = skel_builder
        .open(&mut open_object)
        .context("failed to open BPF skeleton")?;
    let skel = open_skel.load().context("failed to load BPF program")?;

    let entry_opts = UprobeOpts {
        func_name: Some(args.symbol.clone()),
        ..Default::default()
    };
    let _entry_link = skel
        .progs
        .trade_batch_entry
        .attach_uprobe_with_opts(args.pid, &binary, 0, entry_opts)
        .with_context(|| format!("failed to attach uprobe on {}", args.symbol))?;
    println!(
        "attached: uprobe on {}:{} (pid filter: {})",
        binary.display(),
        args.symbol,
        args.pid
    );

    let _ret_link = if args.uretprobe {
        let ret_opts = UprobeOpts {
            func_name: Some(args.symbol.clone()),
            retprobe: true,
            ..Default::default()
        };
        let link = skel
            .progs
            .trade_batch_exit
            .attach_uprobe_with_opts(args.pid, &binary, 0, ret_opts)
            .with_context(|| format!("failed to attach uretprobe on {}", args.symbol))?;
        println!("attached: uretprobe on {}:{}", binary.display(), args.symbol);
        Some(link)
    } else {
        None
    };

    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&skel.maps.events, handle_event)?;
    let rb = rb_builder.build().context("failed to build ring buffer")?;

    println!("watching for hits (Ctrl-C to detach and exit)...");
    loop {
        rb.poll(Duration::from_millis(200))?;
    }
}
