#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "maps.bpf.h"

// Run queue latency: time between a task becoming runnable and getting a CPU,
// per process (resolved to its cgroup in user space). It shows CPU contention
// that CPU usage hides, for example vCPUs competing for host cores, CFS
// throttling aside. sched_switch is a hot path: watch the program run time
// metrics before enabling it fleet wide.

// 21 buckets: up to 1.0s .. 2.1s in microseconds
#define MAX_LATENCY_SLOT 20

struct key_t {
    u32 tgid;
    u32 bucket;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, u32);
    __type(value, u64);
} start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct key_t);
    __type(value, u64);
} run_queue_latency_seconds SEC(".maps");

// The task state field was renamed in kernel 5.14
struct task_struct___o {
    volatile long int state;
} __attribute__((preserve_access_index));

struct task_struct___x {
    unsigned int __state;
} __attribute__((preserve_access_index));

static __always_inline long task_state(struct task_struct *task)
{
    struct task_struct___x *t = (void *) task;

    if (bpf_core_field_exists(t->__state)) {
        return BPF_CORE_READ(t, __state);
    }

    struct task_struct___o *t_o = (void *) task;

    return BPF_CORE_READ(t_o, state);
}

static __always_inline int trace_enqueue(struct task_struct *task)
{
    u32 pid = BPF_CORE_READ(task, pid);
    u64 ts = bpf_ktime_get_ns();

    if (!pid) {
        return 0;
    }

    bpf_map_update_elem(&start, &pid, &ts, BPF_ANY);

    return 0;
}

SEC("raw_tp/sched_wakeup")
int handle_sched_wakeup(struct bpf_raw_tracepoint_args *ctx)
{
    return trace_enqueue((struct task_struct *) ctx->args[0]);
}

SEC("raw_tp/sched_wakeup_new")
int handle_sched_wakeup_new(struct bpf_raw_tracepoint_args *ctx)
{
    return trace_enqueue((struct task_struct *) ctx->args[0]);
}

SEC("raw_tp/sched_switch")
int handle_sched_switch(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *prev = (struct task_struct *) ctx->args[1];
    struct task_struct *next = (struct task_struct *) ctx->args[2];
    struct key_t key = {};
    u32 pid;
    u64 *tsp, delta_us;

    // A preempted task is runnable again right away
    if (task_state(prev) == 0) {
        trace_enqueue(prev);
    }

    pid = BPF_CORE_READ(next, pid);

    tsp = bpf_map_lookup_elem(&start, &pid);
    if (!tsp) {
        return 0;
    }

    delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
    bpf_map_delete_elem(&start, &pid);

    key.tgid = BPF_CORE_READ(next, tgid);
    increment_exp2_histogram(&run_queue_latency_seconds, key, delta_us, MAX_LATENCY_SLOT);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
