#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "maps.bpf.h"

// KVM exits by reason and halt-polling adjustments, for hypervisors (needs the
// kvm module). Halt polling burns host CPU that guests never see; a high exit
// rate for HLT together with halt_poll growth points at it. x86 layouts.

// Tracepoint formats of kvm:kvm_exit and kvm:kvm_halt_poll_ns (the kvm module
// is not in the kernel BTF, so the layouts are spelled out)
struct kvm_exit_ctx {
    u64 common;
    u32 exit_reason;
};

struct kvm_halt_poll_ns_ctx {
    u64 common;
    u8 grow;
    u8 pad[3];
    u32 vcpu_id;
    u32 new;
    u32 old;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, u32);
    __type(value, u64);
} kvm_exits_total SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4);
    __type(key, u32);
    __type(value, u64);
} kvm_halt_poll_adjustments_total SEC(".maps");

SEC("tracepoint/kvm/kvm_exit")
int kvm_exit(struct kvm_exit_ctx *ctx)
{
    u32 reason = ctx->exit_reason & 0xffff;

    increment_map(&kvm_exits_total, &reason, 1);

    return 0;
}

SEC("tracepoint/kvm/kvm_halt_poll_ns")
int kvm_halt_poll_ns(struct kvm_halt_poll_ns_ctx *ctx)
{
    u32 direction = ctx->grow ? 1 : 0;

    increment_map(&kvm_halt_poll_adjustments_total, &direction, 1);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
