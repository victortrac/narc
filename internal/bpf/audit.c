//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define AF_INET 2
#define AF_INET6 10
#define O_CREAT 0100

#define DECISION_ALLOW 1
#define DECISION_DENY  2
#define MAX_HOST_PORT_POLICIES 8

struct inode_key {
    __u32 dev;
    __u64 inode;
};

struct policy_key {
    __u64 pid_tgid;
    __u32 dev;
    __u64 inode;
};

struct network_policy_key {
    __u32 tgid;
    __u16 family;
    __u16 port;   // 0 means any port for this IP/family
    __u8 addr[16];
};

struct network_watch_key {
    __u16 family;
    __u16 port;
    __u8 addr[16];
};

struct hostname_watch_key {
    __u16 port;
    __u64 host_hash;
};

struct hostname_watch_ports_key {
    __u64 host_hash;
};

struct hostname_watch_ports_value {
    __u32 count;
    __u16 ports[MAX_HOST_PORT_POLICIES];
};

struct executable_hostname_policy_key {
    __u32 dev;
    __u32 pad;
    __u64 inode;
    __u16 port;
    __u64 host_hash;
};

struct hostname_port_decision {
    __u16 port;
    __u8 decision;
    __u8 pad;
};

struct executable_hostname_port_policies_key {
    __u32 dev;
    __u32 pad;
    __u64 inode;
    __u64 host_hash;
};

struct executable_hostname_port_policies_value {
    __u32 count;
    struct hostname_port_decision entries[MAX_HOST_PORT_POLICIES];
};

struct executable_network_policy_key {
    __u32 dev;
    __u32 pad;
    __u64 inode;
    __u16 family;
    __u16 port;
    __u8 addr[16];
};

struct executable_identity {
    __u32 dev;
    __u32 pad;
    __u64 inode;
};

// Note on pid_tgid: bpf_get_current_pid_tgid() returns (tgid << 32) | pid.
// tgid = thread group ID = userspace "PID" (what /proc/PID/ uses).
// pid = kernel thread ID = userspace "TID".
// We store tgid first since that's what userspace needs for /proc resolution.
struct audit_event {
    __u32 tgid;   // thread group ID (userspace PID), from pid_tgid >> 32
    __u32 tid;    // thread ID (kernel pid), from pid_tgid & 0xFFFFFFFF
    __u32 uid;
    __u32 dev;
    __u64 inode;
    __u32 decision; // 0 = prompt userspace, 1 = allow, 2 = deny
    char comm[16];
};

// Maps
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10000);
    __type(key, struct inode_key);
    __type(value, __u8);
} sensitive_inodes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct policy_key);
    __type(value, __u8);
} file_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void emit_audit_event(__u64 pid_tgid, __u32 uid, __u32 dev, __u64 inode, __u32 decision, const char comm[16])
{
    struct audit_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return;

    e->tgid = pid_tgid >> 32;
    e->tid = pid_tgid & 0xFFFFFFFF;
    e->uid = uid;
    e->dev = dev;
    e->inode = inode;
    e->decision = decision;
    __builtin_memcpy(&e->comm, comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

struct network_event {
    __u32 tgid;
    __u32 tid;
    __u32 uid;
    __u32 decision;
    __u16 family;
    __u16 port;
    __u8 addr[16];
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 128 * 1024);
} network_events SEC(".maps");

struct dns_lookup_event {
    __u32 tgid;
    __u32 tid;
    __u32 uid;
    __u16 family;
    __u8 addr[16];
    char host[256];
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 128 * 1024);
} dns_lookup_events SEC(".maps");

struct pending_dns_lookup {
    __u64 respp;
    __u16 port;
    char host[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct pending_dns_lookup);
} pending_dns_lookups SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct hostname_watch_key);
    __type(value, __u8);
} hostname_watchlist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct hostname_watch_ports_key);
    __type(value, struct hostname_watch_ports_value);
} hostname_watch_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct executable_hostname_policy_key);
    __type(value, __u8);
} executable_hostname_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct executable_hostname_port_policies_key);
    __type(value, struct executable_hostname_port_policies_value);
} executable_hostname_port_policies SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct executable_network_policy_key);
    __type(value, __u8);
} executable_network_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct executable_identity);
} process_executables SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct network_policy_key);
    __type(value, __u8);
} network_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct network_watch_key);
    __type(value, __u8);
} network_watchlist SEC(".maps");

static __always_inline void emit_dns_lookup_event(__u64 pid_tgid, __u32 uid, __u16 family, const __u8 addr[16], const char host[256], const char comm[16]);

struct user_sockaddr_in {
    __u16 sin_family;
    __u16 sin_port;
    __u32 sin_addr;
    __u8 pad[8];
};

struct user_sockaddr_in6 {
    __u16 sin6_family;
    __u16 sin6_port;
    __u32 sin6_flowinfo;
    __u8 sin6_addr[16];
    __u32 sin6_scope_id;
};

struct user_addrinfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    __u32 ai_addrlen;
    const void *ai_addr;
    const char *ai_canonname;
    struct user_addrinfo *ai_next;
};

static __always_inline __u16 parse_service_port(const char *service)
{
    if (!service)
        return 0;

    char buf[16] = {};
    long copied = bpf_probe_read_user_str(buf, sizeof(buf), service);
    if (copied <= 1)
        return 0;

    if (buf[0] == 'h' && buf[1] == 't' && buf[2] == 't' && buf[3] == 'p' && buf[4] == 0)
        return 80;
    if (buf[0] == 'h' && buf[1] == 't' && buf[2] == 't' && buf[3] == 'p' && buf[4] == 's' && buf[5] == 0)
        return 443;

    __u16 port = 0;
#pragma unroll
    for (int i = 0; i < 5; i++) {
        char c = buf[i];
        if (c == 0)
            return port;
        if (c < '0' || c > '9')
            return 0;
        port = port * 10 + (c - '0');
    }
    return port;
}

static __always_inline void normalize_host(char host[256])
{
    int last = -1;
#pragma unroll
    for (int i = 0; i < 256; i++) {
        char c = host[i];
        if (c == 0)
            break;
        if (c >= 'A' && c <= 'Z')
            host[i] = c + ('a' - 'A');
        last = i;
    }

    if (last >= 0 && host[last] == '.')
        host[last] = 0;
}

static __always_inline __u64 hash_host(const char host[256])
{
    __u64 hash = 1469598103934665603ULL;
#pragma unroll
    for (int i = 0; i < 256; i++) {
        char c = host[i];
        if (c == 0)
            break;
        hash ^= (__u8)c;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static __always_inline int current_executable_identity(__u32 *dev, __u64 *inode)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task)
        return 0;

    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (!mm)
        return 0;

    struct file *exe = BPF_CORE_READ(mm, exe_file);
    if (!exe)
        return 0;

    struct inode *exe_inode = BPF_CORE_READ(exe, f_inode);
    if (!exe_inode)
        return 0;

    *dev = BPF_CORE_READ(exe_inode, i_sb, s_dev);
    *inode = BPF_CORE_READ(exe_inode, i_ino);
    return 1;
}

static __always_inline int tracked_executable_identity(__u32 tgid, __u32 *dev, __u64 *inode)
{
    struct executable_identity *tracked = bpf_map_lookup_elem(&process_executables, &tgid);
    if (tracked) {
        *dev = tracked->dev;
        *inode = tracked->inode;
        return 1;
    }

    return current_executable_identity(dev, inode);
}

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u8);
} tainted_pids SEC(".maps");

SEC("uprobe/getaddrinfo")
int audit_getaddrinfo(struct pt_regs *ctx)
{
    const char *node = (const char *)PT_REGS_PARM1(ctx);
    const char *service = (const char *)PT_REGS_PARM2(ctx);
    const void *respp = (const void *)PT_REGS_PARM4(ctx);
    if (!node || !respp)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct pending_dns_lookup pending = {};
    pending.respp = (__u64)respp;
    long copied = bpf_probe_read_user_str(pending.host, sizeof(pending.host), node);
    if (copied <= 1)
        return 0;
    pending.port = parse_service_port(service);
    normalize_host(pending.host);

    bpf_map_update_elem(&pending_dns_lookups, &pid_tgid, &pending, BPF_ANY);
    return 0;
}

SEC("uretprobe/getaddrinfo")
int audit_getaddrinfo_ret(struct pt_regs *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct pending_dns_lookup *pending = bpf_map_lookup_elem(&pending_dns_lookups, &pid_tgid);
    if (!pending)
        return 0;

    int ret = PT_REGS_RC(ctx);
    if (ret != 0)
        goto cleanup;

    struct user_addrinfo *result = 0;
    const void *respp = (const void *)(unsigned long)pending->respp;
    if (bpf_probe_read_user(&result, sizeof(result), respp) != 0 || !result)
        goto cleanup;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));
    __u32 tgid = pid_tgid >> 32;
    __u8 watch_enabled = 0;
    __u8 *decision = 0;
    struct hostname_watch_ports_value *watch_ports = 0;
    struct executable_hostname_port_policies_value *policy_ports = 0;

    if (pending->host[0] != 0) {
        __u64 host_hash = hash_host(pending->host);
        if (pending->port != 0) {
            struct hostname_watch_key watch_template = {
                .port = pending->port,
                .host_hash = host_hash,
            };
            if (bpf_map_lookup_elem(&hostname_watchlist, &watch_template))
                watch_enabled = 1;

            __u32 exe_dev = 0;
            __u64 exe_inode = 0;
            if (tracked_executable_identity(tgid, &exe_dev, &exe_inode)) {
                struct executable_hostname_policy_key exact_key = {
                    .dev = exe_dev,
                    .inode = exe_inode,
                    .port = pending->port,
                    .host_hash = watch_template.host_hash,
                };
                decision = bpf_map_lookup_elem(&executable_hostname_policy, &exact_key);
            }
            if (!decision) {
                struct executable_hostname_policy_key wildcard_key = {
                    .port = pending->port,
                    .host_hash = host_hash,
                };
                decision = bpf_map_lookup_elem(&executable_hostname_policy, &wildcard_key);
            }
        } else {
            struct hostname_watch_ports_key watch_ports_key = {
                .host_hash = host_hash,
            };
            watch_ports = bpf_map_lookup_elem(&hostname_watch_ports, &watch_ports_key);

            __u32 exe_dev = 0;
            __u64 exe_inode = 0;
            if (tracked_executable_identity(tgid, &exe_dev, &exe_inode)) {
                struct executable_hostname_port_policies_key exact_key = {
                    .dev = exe_dev,
                    .inode = exe_inode,
                    .host_hash = host_hash,
                };
                policy_ports = bpf_map_lookup_elem(&executable_hostname_port_policies, &exact_key);
            }
            if (!policy_ports) {
                struct executable_hostname_port_policies_key wildcard_key = {
                    .host_hash = host_hash,
                };
                policy_ports = bpf_map_lookup_elem(&executable_hostname_port_policies, &wildcard_key);
            }
        }
    }

#pragma unroll
    for (int i = 0; i < 8; i++) {
        if (!result)
            break;

        struct user_addrinfo ai = {};
        if (bpf_probe_read_user(&ai, sizeof(ai), result) != 0)
            break;

        if (ai.ai_family == AF_INET && ai.ai_addr) {
            struct user_sockaddr_in in4 = {};
            if (bpf_probe_read_user(&in4, sizeof(in4), ai.ai_addr) == 0) {
                __u8 addr[16] = {};
                __builtin_memcpy(addr, &in4.sin_addr, 4);
                if (watch_enabled) {
                    struct network_watch_key watch_key = {
                        .family = AF_INET,
                        .port = pending->port,
                    };
                    __builtin_memcpy(watch_key.addr, addr, sizeof(watch_key.addr));
                    __u8 enabled = 1;
                    bpf_map_update_elem(&network_watchlist, &watch_key, &enabled, BPF_ANY);
                }
                if (decision) {
                    struct network_policy_key policy_key = {
                        .tgid = tgid,
                        .family = AF_INET,
                        .port = pending->port,
                    };
                    __builtin_memcpy(policy_key.addr, addr, sizeof(policy_key.addr));
                    bpf_map_update_elem(&network_policy, &policy_key, decision, BPF_ANY);
                }
                if (watch_ports) {
#pragma unroll
                    for (int j = 0; j < MAX_HOST_PORT_POLICIES; j++) {
                        if (j >= watch_ports->count)
                            break;
                        struct network_watch_key watch_key = {
                            .family = AF_INET,
                            .port = watch_ports->ports[j],
                        };
                        __builtin_memcpy(watch_key.addr, addr, sizeof(watch_key.addr));
                        __u8 enabled = 1;
                        bpf_map_update_elem(&network_watchlist, &watch_key, &enabled, BPF_ANY);
                    }
                }
                if (policy_ports) {
#pragma unroll
                    for (int j = 0; j < MAX_HOST_PORT_POLICIES; j++) {
                        if (j >= policy_ports->count)
                            break;
                        struct hostname_port_decision entry = policy_ports->entries[j];
                        if (entry.decision != DECISION_ALLOW && entry.decision != DECISION_DENY)
                            continue;
                        struct network_policy_key policy_key = {
                            .tgid = tgid,
                            .family = AF_INET,
                            .port = entry.port,
                        };
                        __builtin_memcpy(policy_key.addr, addr, sizeof(policy_key.addr));
                        __u8 policy_decision = entry.decision;
                        bpf_map_update_elem(&network_policy, &policy_key, &policy_decision, BPF_ANY);
                    }
                }
                emit_dns_lookup_event(pid_tgid, uid, AF_INET, addr, pending->host, comm);
            }
        } else if (ai.ai_family == AF_INET6 && ai.ai_addr) {
            struct user_sockaddr_in6 in6 = {};
            if (bpf_probe_read_user(&in6, sizeof(in6), ai.ai_addr) == 0) {
                if (watch_enabled) {
                    struct network_watch_key watch_key = {
                        .family = AF_INET6,
                        .port = pending->port,
                    };
                    __builtin_memcpy(watch_key.addr, in6.sin6_addr, sizeof(watch_key.addr));
                    __u8 enabled = 1;
                    bpf_map_update_elem(&network_watchlist, &watch_key, &enabled, BPF_ANY);
                }
                if (decision) {
                    struct network_policy_key policy_key = {
                        .tgid = tgid,
                        .family = AF_INET6,
                        .port = pending->port,
                    };
                    __builtin_memcpy(policy_key.addr, in6.sin6_addr, sizeof(policy_key.addr));
                    bpf_map_update_elem(&network_policy, &policy_key, decision, BPF_ANY);
                }
                if (watch_ports) {
#pragma unroll
                    for (int j = 0; j < MAX_HOST_PORT_POLICIES; j++) {
                        if (j >= watch_ports->count)
                            break;
                        struct network_watch_key watch_key = {
                            .family = AF_INET6,
                            .port = watch_ports->ports[j],
                        };
                        __builtin_memcpy(watch_key.addr, in6.sin6_addr, sizeof(watch_key.addr));
                        __u8 enabled = 1;
                        bpf_map_update_elem(&network_watchlist, &watch_key, &enabled, BPF_ANY);
                    }
                }
                if (policy_ports) {
#pragma unroll
                    for (int j = 0; j < MAX_HOST_PORT_POLICIES; j++) {
                        if (j >= policy_ports->count)
                            break;
                        struct hostname_port_decision entry = policy_ports->entries[j];
                        if (entry.decision != DECISION_ALLOW && entry.decision != DECISION_DENY)
                            continue;
                        struct network_policy_key policy_key = {
                            .tgid = tgid,
                            .family = AF_INET6,
                            .port = entry.port,
                        };
                        __builtin_memcpy(policy_key.addr, in6.sin6_addr, sizeof(policy_key.addr));
                        __u8 policy_decision = entry.decision;
                        bpf_map_update_elem(&network_policy, &policy_key, &policy_decision, BPF_ANY);
                    }
                }
                emit_dns_lookup_event(pid_tgid, uid, AF_INET6, in6.sin6_addr, pending->host, comm);
            }
        }

        result = ai.ai_next;
    }

cleanup:
    bpf_map_delete_elem(&pending_dns_lookups, &pid_tgid);
    return 0;
}

struct create_intent {
    char path[256];
};

struct create_event {
    __u32 tgid;
    __u32 tid;
    __u32 uid;
    char path[256];
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct create_intent);
} pending_creates SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 128 * 1024);
} create_events SEC(".maps");

static __always_inline void emit_network_event(__u64 pid_tgid, __u32 uid, __u32 decision, __u16 family, __u16 port, const __u8 addr[16], const char comm[16])
{
    struct network_event *e = bpf_ringbuf_reserve(&network_events, sizeof(*e), 0);
    if (!e)
        return;

    e->tgid = pid_tgid >> 32;
    e->tid = pid_tgid & 0xFFFFFFFF;
    e->uid = uid;
    e->decision = decision;
    e->family = family;
    e->port = port;
    __builtin_memcpy(&e->addr, addr, sizeof(e->addr));
    __builtin_memcpy(&e->comm, comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_dns_lookup_event(__u64 pid_tgid, __u32 uid, __u16 family, const __u8 addr[16], const char host[256], const char comm[16])
{
    struct dns_lookup_event *e = bpf_ringbuf_reserve(&dns_lookup_events, sizeof(*e), 0);
    if (!e)
        return;

    e->tgid = pid_tgid >> 32;
    e->tid = pid_tgid & 0xFFFFFFFF;
    e->uid = uid;
    e->family = family;
    __builtin_memcpy(&e->addr, addr, sizeof(e->addr));
    __builtin_memcpy(&e->host, host, sizeof(e->host));
    __builtin_memcpy(&e->comm, comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_create_event(__u64 pid_tgid, __u32 uid, const char path[256], const char comm[16])
{
    struct create_event *e = bpf_ringbuf_reserve(&create_events, sizeof(*e), 0);
    if (!e)
        return;

    e->tgid = pid_tgid >> 32;
    e->tid = pid_tgid & 0xFFFFFFFF;
    e->uid = uid;
    __builtin_memcpy(&e->path, path, sizeof(e->path));
    __builtin_memcpy(&e->comm, comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

static __always_inline int is_public_ipv4(const __u8 addr[16])
{
    if (addr[0] == 10)
        return false;
    if (addr[0] == 127)
        return false;
    if (addr[0] == 169 && addr[1] == 254)
        return false;
    if (addr[0] == 172 && addr[1] >= 16 && addr[1] <= 31)
        return false;
    if (addr[0] == 192 && addr[1] == 168)
        return false;
    return true;
}

static __always_inline int is_public_ipv6(const __u8 addr[16])
{
    if (addr[0] == 0xfc || addr[0] == 0xfd)
        return false;
    if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80)
        return false;
    if (addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == 0 &&
        addr[4] == 0 && addr[5] == 0 && addr[6] == 0 && addr[7] == 0 &&
        addr[8] == 0 && addr[9] == 0 && addr[10] == 0 && addr[11] == 0 &&
        addr[12] == 0 && addr[13] == 0 && addr[14] == 0 && addr[15] == 1)
        return false;
    return true;
}

// LSM hook for file_open
SEC("lsm/file_open")
int BPF_PROG(audit_file_open, struct file *file, int ret)
{
    if (ret != 0)
        return ret;

    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u32 dev = BPF_CORE_READ(inode, i_sb, s_dev);
    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    struct inode_key ikey = { .dev = dev, .inode = ino };
    if (!bpf_map_lookup_elem(&sensitive_inodes, &ikey))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct policy_key pkey = {
        .pid_tgid = pid_tgid,
        .dev = dev,
        .inode = ino,
    };
    __u8 *decision = bpf_map_lookup_elem(&file_policy, &pkey);
    if (decision) {
        if (*decision == DECISION_ALLOW) {
            emit_audit_event(pid_tgid, uid, dev, ino, DECISION_ALLOW, comm);
            return 0;
        }
        if (*decision == DECISION_DENY) {
            emit_audit_event(pid_tgid, uid, dev, ino, DECISION_DENY, comm);
            return -EPERM;
        }
    }

    emit_audit_event(pid_tgid, uid, dev, ino, 0, comm);
    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(audit_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    if (!address)
        return 0;

    __u16 family = BPF_CORE_READ(address, sa_family);
    __u16 port = 0;
    __u8 addr[16] = {};

    if (family == AF_INET) {
        struct sockaddr_in in4 = {};
        if (bpf_probe_read_kernel(&in4, sizeof(in4), address) != 0)
            return 0;
        port = __builtin_bswap16(in4.sin_port);
        __builtin_memcpy(addr, &in4.sin_addr.s_addr, 4);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 in6 = {};
        if (bpf_probe_read_kernel(&in6, sizeof(in6), address) != 0)
            return 0;
        port = __builtin_bswap16(in6.sin6_port);
        __builtin_memcpy(addr, &in6.sin6_addr.in6_u.u6_addr8, 16);
    } else {
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));

    int is_public = family == AF_INET ? is_public_ipv4(addr) : is_public_ipv6(addr);
    struct network_policy_key key = {
        .tgid = tgid,
        .family = family,
        .port = port,
    };
    __builtin_memcpy(key.addr, addr, sizeof(key.addr));

    __u8 *decision = bpf_map_lookup_elem(&network_policy, &key);
    if (!decision) {
        key.port = 0;
        decision = bpf_map_lookup_elem(&network_policy, &key);
    }

    if (!decision) {
        __u32 exe_dev = 0;
        __u64 exe_inode = 0;
        if (tracked_executable_identity(tgid, &exe_dev, &exe_inode)) {
            struct executable_network_policy_key exact_key = {
                .dev = exe_dev,
                .inode = exe_inode,
                .family = family,
                .port = port,
            };
            __builtin_memcpy(exact_key.addr, addr, sizeof(exact_key.addr));
            decision = bpf_map_lookup_elem(&executable_network_policy, &exact_key);
            if (!decision) {
                exact_key.port = 0;
                decision = bpf_map_lookup_elem(&executable_network_policy, &exact_key);
            }
            if (!decision) {
                __builtin_memset(exact_key.addr, 0, sizeof(exact_key.addr));
                exact_key.port = port;
                decision = bpf_map_lookup_elem(&executable_network_policy, &exact_key);
            }
            if (!decision) {
                exact_key.port = 0;
                decision = bpf_map_lookup_elem(&executable_network_policy, &exact_key);
            }
        }
    }
    if (!decision) {
        struct executable_network_policy_key wildcard_key = {
            .family = family,
            .port = port,
        };
        __builtin_memcpy(wildcard_key.addr, addr, sizeof(wildcard_key.addr));
        decision = bpf_map_lookup_elem(&executable_network_policy, &wildcard_key);
        if (!decision) {
            wildcard_key.port = 0;
            decision = bpf_map_lookup_elem(&executable_network_policy, &wildcard_key);
        }
    }

    if (decision) {
        if (*decision == DECISION_ALLOW) {
            emit_network_event(pid_tgid, uid, DECISION_ALLOW, family, port, addr, comm);
            return 0;
        }
        if (*decision == DECISION_DENY) {
            emit_network_event(pid_tgid, uid, DECISION_DENY, family, port, addr, comm);
            return -EPERM;
        }
    }

    struct network_watch_key watch_key = {
        .family = family,
        .port = port,
    };
    __builtin_memcpy(watch_key.addr, addr, sizeof(watch_key.addr));
    if (bpf_map_lookup_elem(&network_watchlist, &watch_key)) {
        emit_network_event(pid_tgid, uid, DECISION_ALLOW, family, port, addr, comm);
        return 0;
    }

    if (!bpf_map_lookup_elem(&tainted_pids, &tgid))
        return 0;

    if (!is_public) {
        emit_network_event(pid_tgid, uid, DECISION_ALLOW, family, port, addr, comm);
        return 0;
    }

    emit_network_event(pid_tgid, uid, 0, family, port, addr, comm);
    return -EPERM;
}

// Process exec tracepoint for pre-populating policies
struct exec_event {
    __u32 tgid;   // thread group ID (userspace PID)
    __u32 tid;    // thread ID
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024);
} exec_events SEC(".maps");

SEC("tp_btf/sched_process_exec")
int BPF_PROG(audit_process_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    struct executable_identity identity = {};
    struct file *file = BPF_CORE_READ(bprm, file);
    if (file) {
        struct inode *inode = BPF_CORE_READ(file, f_inode);
        if (inode) {
            identity.dev = BPF_CORE_READ(inode, i_sb, s_dev);
            identity.inode = BPF_CORE_READ(inode, i_ino);
        }
    }
    if (identity.inode == 0)
        current_executable_identity(&identity.dev, &identity.inode);
    if (identity.inode != 0)
        bpf_map_update_elem(&process_executables, &tgid, &identity, BPF_ANY);

    struct exec_event *e = bpf_ringbuf_reserve(&exec_events, sizeof(*e), 0);
    if (e) {
        e->tgid = pid_tgid >> 32;
        e->tid = pid_tgid & 0xFFFFFFFF;
        bpf_get_current_comm(&e->comm, sizeof(e->comm));
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}

struct trace_event_raw_sys_enter_args {
    __u64 unused;
    long id;
    unsigned long args[6];
};

struct trace_event_raw_sys_exit_args {
    __u64 unused;
    long id;
    long ret;
};

SEC("tracepoint/syscalls/sys_enter_openat")
int audit_enter_openat(struct trace_event_raw_sys_enter_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    if (!bpf_map_lookup_elem(&tainted_pids, &tgid))
        return 0;

    int flags = (int)ctx->args[2];
    if (!(flags & O_CREAT))
        return 0;

    const char *filename = (const char *)ctx->args[1];
    struct create_intent intent = {};
    long copied = bpf_probe_read_user_str(intent.path, sizeof(intent.path), filename);
    if (copied <= 0)
        return 0;

    bpf_map_update_elem(&pending_creates, &pid_tgid, &intent, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int audit_exit_openat(struct trace_event_raw_sys_exit_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct create_intent *intent = bpf_map_lookup_elem(&pending_creates, &pid_tgid);
    if (!intent)
        return 0;

    if (ctx->ret >= 0) {
        char comm[16];
        __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
        bpf_get_current_comm(&comm, sizeof(comm));
        emit_create_event(pid_tgid, uid, intent->path, comm);
    }

    bpf_map_delete_elem(&pending_creates, &pid_tgid);
    return 0;
}

// Process exit tracepoint for cleanup
struct exit_event {
    __u32 tgid;   // thread group ID (userspace PID)
    __u32 tid;    // thread ID
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024);
} exit_events SEC(".maps");

SEC("tp_btf/sched_process_exit")
int BPF_PROG(audit_process_exit, struct task_struct *task)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = pid_tgid & 0xFFFFFFFF;
    if (tgid == tid)
        bpf_map_delete_elem(&process_executables, &tgid);

    struct exit_event *e = bpf_ringbuf_reserve(&exit_events, sizeof(*e), 0);
    if (e) {
        e->tgid = pid_tgid >> 32;
        e->tid = pid_tgid & 0xFFFFFFFF;
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}
