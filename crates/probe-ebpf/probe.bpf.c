// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// uprobe/uretprobe pair, attach target resolved at runtime by the loader
// (no target baked into SEC("uprobe")). Streams a record per call/return
// to userspace via a ring buffer.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct trade_batch_event {
	__u64 pid_tgid;
	__u64 orders_ptr;
	__u64 len;
	__u64 ret_val;
	__u8 is_return;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("uprobe")
int BPF_KPROBE(trade_batch_entry, void *orders, __u64 len)
{
	struct trade_batch_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->pid_tgid = bpf_get_current_pid_tgid();
	e->orders_ptr = (__u64)orders;
	e->len = len;
	e->ret_val = 0;
	e->is_return = 0;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("uretprobe")
int BPF_KRETPROBE(trade_batch_exit, __u64 ret)
{
	struct trade_batch_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->pid_tgid = bpf_get_current_pid_tgid();
	e->orders_ptr = 0;
	e->len = 0;
	e->ret_val = ret;
	e->is_return = 1;

	bpf_ringbuf_submit(e, 0);
	return 0;
}
