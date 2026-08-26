use std::env;
use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

const SRC: &str = "../probe-ebpf/probe.bpf.c";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("probe.skel.rs");

    // libbpf headers (bpf_helpers.h, bpf_tracing.h) are vendored into
    // ../probe-ebpf/bpf/ rather than discovered from libbpf-sys — no
    // system libbpf-devel needed.
    SkeletonBuilder::new()
        .source(SRC)
        .clang_args(["-I", "../probe-ebpf"])
        .build_and_generate(&out)
        .expect("failed to build BPF skeleton");

    println!("cargo:rerun-if-changed={SRC}");
    println!("cargo:rerun-if-changed=../probe-ebpf/vmlinux.h");
}
