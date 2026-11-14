#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "maps.bpf.h"

// Lifecycle of RDMA connection manager user space handles (module rdma_ucm):
// every open should meet a close and every create_id a destroy_id. The probes
// attach only when the module is loaded; a missing module only skips them.
enum event_t {
    EVENT_OPEN = 1,
    EVENT_CLOSE = 2,
    EVENT_CREATE_ID = 3,
    EVENT_DESTROY_ID = 4,
    EVENT_CONNECT = 5,
};

struct key_t {
    u32 event;
    u32 tgid;
    u8 comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 2048);
    __type(key, struct key_t);
    __type(value, u64);
} rdma_ucm_events_total SEC(".maps");

static __always_inline int count(u32 event)
{
    struct key_t key = {.event = event};

    key.tgid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&key.comm, sizeof(key.comm));
    increment_map(&rdma_ucm_events_total, &key, 1);

    return 0;
}

SEC("kprobe/ucma_open")
int kprobe_ucma_open(struct pt_regs *ctx)
{
    return count(EVENT_OPEN);
}

SEC("kprobe/ucma_close")
int kprobe_ucma_close(struct pt_regs *ctx)
{
    return count(EVENT_CLOSE);
}

SEC("kprobe/ucma_create_id")
int kprobe_ucma_create_id(struct pt_regs *ctx)
{
    return count(EVENT_CREATE_ID);
}

SEC("kprobe/ucma_destroy_id")
int kprobe_ucma_destroy_id(struct pt_regs *ctx)
{
    return count(EVENT_DESTROY_ID);
}

SEC("kprobe/ucma_connect")
int kprobe_ucma_connect(struct pt_regs *ctx)
{
    return count(EVENT_CONNECT);
}

char LICENSE[] SEC("license") = "GPL";
