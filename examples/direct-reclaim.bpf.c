#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "maps.bpf.h"

// Time tasks spend in direct reclaim, globally (kind 0, the machine is short
// of memory) and in reclaim triggered by a memory cgroup limit (kind 1, the
// container is at its limit). It is the per-container memory stall signal on
// cgroup v1, where pressure stall information does not exist per cgroup.

// 21 buckets: up to 1.0s .. 2.1s in microseconds
#define MAX_LATENCY_SLOT 20

struct start_key_t {
    u32 pid;
    u32 kind;
};

struct key_t {
    u32 kind;
    u32 tgid;
    u32 bucket;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct start_key_t);
    __type(value, u64);
} start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct key_t);
    __type(value, u64);
} direct_reclaim_latency_seconds SEC(".maps");

static __always_inline int begin(u32 kind)
{
    struct start_key_t key = {.pid = bpf_get_current_pid_tgid(), .kind = kind};
    u64 ts = bpf_ktime_get_ns();

    bpf_map_update_elem(&start, &key, &ts, BPF_ANY);

    return 0;
}

static __always_inline int end(u32 kind)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct start_key_t skey = {.pid = pid_tgid, .kind = kind};
    struct key_t key = {.kind = kind, .tgid = pid_tgid >> 32};
    u64 *tsp, delta_us;

    tsp = bpf_map_lookup_elem(&start, &skey);
    if (!tsp) {
        return 0;
    }

    delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
    bpf_map_delete_elem(&start, &skey);

    increment_exp2_histogram(&direct_reclaim_latency_seconds, key, delta_us, MAX_LATENCY_SLOT);

    return 0;
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_begin")
int direct_reclaim_begin(void *ctx)
{
    return begin(0);
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_end")
int direct_reclaim_end(void *ctx)
{
    return end(0);
}

SEC("tracepoint/vmscan/mm_vmscan_memcg_reclaim_begin")
int memcg_reclaim_begin(void *ctx)
{
    return begin(1);
}

SEC("tracepoint/vmscan/mm_vmscan_memcg_reclaim_end")
int memcg_reclaim_end(void *ctx)
{
    return end(1);
}

char LICENSE[] SEC("license") = "GPL";
