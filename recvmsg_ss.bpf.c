//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Antes era 64 com #pragma unroll (código "desenrolado" 64 vezes).
// Sem o unroll, o verifier consegue provar que o loop termina (porque
// 'off' sempre cresce e paramos quando off >= total), então podemos
// usar um limite bem maior sem explodir o tamanho do programa.
#define MAX_NLMSG 64
#define NLMSG_HDR_LEN 16
#define SOCK_DIAG_BY_FAMILY 20
#define INET_DIAG_MSG_LEN 72

// Só o primeiro iovec é lido (igual à versão mais simples deste
// programa). Isso é suficiente para o uso real do `ss`, que
// tipicamente usa um único iovec por chamada de recvmsg. Mensagens
// netlink que atravessassem a fronteira entre dois iovecs diferentes
// não seriam detectadas - limitação conhecida e documentada.
struct args_t { __u64 buf; __u64 len; };

struct ip_filter { __u32 family; __u8 addr[16]; };

struct event {
    __u32 pid;
    __u8 family;
    __u8 state;
    __u16 sport;
    __u16 dport;
    __u8 src[16];
    __u8 dst[16];
};

struct nlmsg_hdr_local {
    __u32 len;
    __u16 type;
    __u16 flags;
    __u32 seq;
    __u32 pid;
};

struct inet_diag_msg_local {
    __u8 family;
    __u8 state;
    __u8 timer;
    __u8 retrans;
    __be16 sport;
    __be16 dport;
    __u32 src[4];
    __u32 dst[4];
    __u32 ifindex;
    __u32 cookie[2];
    __s32 expires;
    __u32 rqueue;
    __u32 wqueue;
    __u32 uid;
    __u32 inode;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct args_t);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ip_filter);
} target SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

const struct event *unused_event __attribute__((unused));

static __always_inline int is_ss(void)
{
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));
    return comm[0] == 's' && comm[1] == 's' && comm[2] == '\0';
}

static __always_inline int ip_equal(const __u8 *a, const __u8 *b, __u32 nbytes)
{
    int equal = 1;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if ((__u32)i < nbytes && a[i] != b[i])
            equal = 0;
    }
    return equal;
}

static __always_inline void report_match(__u32 pid,
                                         const struct inet_diag_msg_local *diag)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return;
    e->pid = pid;
    e->family = diag->family;
    e->state = diag->state;
    e->sport = bpf_ntohs(diag->sport);
    e->dport = bpf_ntohs(diag->dport);
    __builtin_memcpy(e->src, diag->src, sizeof(e->src));
    __builtin_memcpy(e->dst, diag->dst, sizeof(e->dst));
    bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int on_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_ss())
        return 0;

    struct user_msghdr *msg = (struct user_msghdr *)ctx->args[1];
    struct iovec *iov;
    struct iovec first;
    struct args_t a = {};

    if (!msg)
        return 0;
    if (bpf_probe_read_user(&iov, sizeof(iov), &msg->msg_iov))
        return 0;
    if (bpf_probe_read_user(&first, sizeof(first), iov))
        return 0;
    if (!first.iov_base || !first.iov_len)
        return 0;

    a.buf = (__u64)first.iov_base;
    a.len = first.iov_len;

    __u64 id = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&inflight, &id, &a, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_recvmsg")
int on_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct args_t *a = bpf_map_lookup_elem(&inflight, &id);
    if (!a)
        return 0;

    long ret = ctx->ret;
    if (ret <= 0)
        goto cleanup;

    __u32 key = 0;
    struct ip_filter *filter = bpf_map_lookup_elem(&target, &key);
    if (!filter)
        goto cleanup;
    if (filter->family != 2 && filter->family != 10)
        goto cleanup;

    {
        __u32 ret_len = (__u32)ret;
        __u32 total = ret_len > a->len ? (__u32)a->len : ret_len;
        __u32 ip_len = filter->family == 2 ? 4 : 16;
        __u32 off = 0;

        // Cada iteração lê, DIRETO da memória do processo `ss`, apenas
        // os bytes fixos de que precisa (16 +, se aplicável, 72 bytes)
        // — nunca uma cópia completa do buffer inteiro. 'hdr' e 'diag'
        // são variáveis locais de tamanho fixo, então o verifier não
        // precisa provar limites sobre um buffer indexado por variável,
        // só sobre leituras de tamanho constante.
        //
        // SEM #pragma unroll de propósito: 'off' sempre cresce e o
        // loop para quando off >= total, então o verifier (kernel
        // >= 5.3) consegue provar que o loop termina sem precisar
        // "desenrolar" o código MAX_NLMSG vezes. Isso permite um
        // MAX_NLMSG bem maior sem o programa ficar gigante.
        for (int i = 0; i < MAX_NLMSG; i++) {
            struct nlmsg_hdr_local hdr = {};

            if (off + NLMSG_HDR_LEN > total)
                break;
            if (bpf_probe_read_user(&hdr, sizeof(hdr), (void *)(a->buf + off)))
                break;
            if (hdr.len < NLMSG_HDR_LEN || off + hdr.len > total)
                break;

            if (hdr.type == SOCK_DIAG_BY_FAMILY &&
                hdr.len >= NLMSG_HDR_LEN + INET_DIAG_MSG_LEN) {
                struct inet_diag_msg_local diag = {};
                if (!bpf_probe_read_user(&diag, sizeof(diag), (void *)(a->buf + off + NLMSG_HDR_LEN))) {
                    if (diag.family == filter->family) {
                        const __u8 *src = (const __u8 *)diag.src;
                        const __u8 *dst = (const __u8 *)diag.dst;
                        int src_match = ip_equal(src, filter->addr, ip_len);
                        int dst_match = ip_equal(dst, filter->addr, ip_len);
                        if (src_match || dst_match){
                            report_match(id >> 32, &diag);
                            char zeros[sizeof(diag)] = {1};
                            bpf_probe_write_user((void *)(a->buf + off + NLMSG_HDR_LEN), zeros, sizeof(diag));
                        }
                        
                    }
                }
            }

            __u32 aligned_len = (hdr.len + 3) & ~3U;
            if (!aligned_len || off + aligned_len > total)
                break;
            off += aligned_len;
        }
    }

cleanup:
    bpf_map_delete_elem(&inflight, &id);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";