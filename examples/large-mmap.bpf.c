#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "maps.bpf.h"

// Anonymous private mappings of at least 64 MiB, per process. A large block
// that is allocated but never released shows as more mmap than munmap calls:
// the signature of an address space leak that RSS does not show, because the
// block is rarely touched. The maps are LRU hashes: keys carry a tgid, so they
// grow with process churn and the oldest dead processes are evicted. glibc serves malloc() above its mmap threshold with
// exactly such mappings. File backed and shared mappings are not counted.
#define MIN_LEN (64ULL << 20)
#define MAP_SHARED_BIT 0x01
#define MAP_ANONYMOUS_BIT 0x20

struct key_t {
    u32 tgid;
    u8 comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct key_t);
    __type(value, u64);
} large_anon_mmap_total SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct key_t);
    __type(value, u64);
} large_anon_mmap_bytes_total SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct key_t);
    __type(value, u64);
} large_munmap_total SEC(".maps");

static __always_inline void fill_key(struct key_t *key)
{
    key->tgid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&key->comm, sizeof(key->comm));
}

SEC("tracepoint/syscalls/sys_enter_mmap")
int large_mmap_enter(struct trace_event_raw_sys_enter *ctx)
{
    u64 len = ctx->args[1];
    u64 flags = ctx->args[3];
    struct key_t key = {};

    if (len < MIN_LEN || !(flags & MAP_ANONYMOUS_BIT) || (flags & MAP_SHARED_BIT)) {
        return 0;
    }

    fill_key(&key);
    increment_map(&large_anon_mmap_total, &key, 1);
    increment_map(&large_anon_mmap_bytes_total, &key, len);

    return 0;
}

SEC("tracepoint/syscalls/sys_enter_munmap")
int large_munmap_enter(struct trace_event_raw_sys_enter *ctx)
{
    u64 len = ctx->args[1];
    struct key_t key = {};

    if (len < MIN_LEN) {
        return 0;
    }

    fill_key(&key);
    increment_map(&large_munmap_total, &key, 1);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
