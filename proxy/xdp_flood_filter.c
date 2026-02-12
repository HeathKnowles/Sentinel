/*
 * XDP Flood Filter - Stateless, High-Performance Flood Protection
 * 
 * Features:
 * - <1μs latency processing at NIC level
 * - Stateless-first design with minimal state
 * - Per-CPU optimized maps for lockless operation
 * - Multi-mode operation (whitelist, blacklist, rate limiting, adaptive)
 * - Controller-driven configuration via eBPF maps
 */

#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/udp.h>
#include <uapi/linux/icmp.h>
#include <uapi/linux/in.h>

#include "xdp_flood_filter.h"

/* BCC-specific helpers */
#define bpf_htons(x) __constant_htons(x)

/* BPF maps - map-controlled configuration */

/* Global configuration map */
BPF_ARRAY(config_map, struct filter_config, 1);

/* IP whitelist/blacklist map */
BPF_HASH(ip_rules_map, u32, struct ip_rule, 1000000);

/* Per-CPU rate limiting state (lockless) */
BPF_PERCPU_HASH(rate_limit_map, u32, struct rate_state, 1000000);

/* Per-CPU statistics (lockless) */
BPF_PERCPU_ARRAY(stats_map, struct filter_stats, 1);

/* Helper: parse IP header */
static __always_inline struct iphdr *parse_iphdr(void *data, void *data_end)
{
    struct ethhdr *eth = data;
    struct iphdr *iph;

    /* Bounds check for Ethernet header */
    if ((void *)(eth + 1) > data_end)
        return NULL;

    /* Only process IPv4 */
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return NULL;

    iph = (struct iphdr *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return NULL;

    return iph;
}

/* Helper: check if packet is SYN flood candidate */
static __always_inline int is_syn_packet(struct iphdr *iph, void *data_end)
{
    struct tcphdr *tcph;

    if (iph->protocol != IPPROTO_TCP)
        return 0;

    tcph = (struct tcphdr *)((void *)iph + (iph->ihl * 4));
    if ((void *)(tcph + 1) > data_end)
        return 0;

    /* Check for SYN flathout ACK (SYN flood pattern) */
    return (tcph->syn && !tcph->ack);
}

/* Helper: update statistics (per-CPU, lockless) */
static __always_inline void update_stats(int drop_reason)
{
    u32 key = STATS_KEY;
    struct filter_stats *stats;

    stats = stats_map.lookup(&key);
    if (!stats)
        return;

    __sync_fetch_and_add(&stats->total_packets, 1);

    if (drop_reason == ACTION_DROP) {
        __sync_fetch_and_add(&stats->total_dropped, 1);
    }
}

/* Helper: check rate limit (stateless with time windows) */
static __always_inline int check_rate_limit(u32 src_ip, u32 threshold)
{
    struct rate_state *state;
    u64 now = bpf_ktime_get_ns();
    u64 window_ns = 1000000000; /* 1 second window */

    state = rate_limit_map.lookup(&src_ip);
    if (!state) {
        /* First packet from this IP - allow and initialize */
        struct rate_state new_state = {
            .pps_count = 1,
            .window_start = now
        };
        rate_limit_map.update(&src_ip, &new_state);
        return 0; /* Allow */
    }

    /* Check if we're in a new time window */
    if (now - state->window_start > window_ns) {
        /* Reset counter for new window */
        state->pps_count = 1;
        state->window_start = now;
        return 0; /* Allow */
    }

    /* Increment counter and check threshold */
    state->pps_count++;
    if (state->pps_count > threshold) {
        return 1; /* Drop - rate limit exceeded */
    }

    return 0; /* Allow */
}

/* Main XDP program */
int xdp_flood_filter_main(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct filter_config *config;
    struct ip_rule *rule;
    struct iphdr *iph;
    u32 key = CONFIG_KEY;
    u32 src_ip;

    /* Load configuration */
    config = config_map.lookup(&key);
    if (!config || config->mode == MODE_DISABLED) {
        return XDP_PASS;
    }

    /* Parse IP header */
    iph = parse_iphdr(data, data_end);
    if (!iph) {
        return XDP_PASS;
    }

    src_ip = iph->saddr;

    /* MODE 1: Whitelist - stateless, map-controlled */
    if (config->mode == MODE_WHITELIST) {
        rule = ip_rules_map.lookup(&src_ip);
        if (rule && rule->action == ACTION_PASS) {
            __sync_fetch_and_add(&rule->hits, 1);
            update_stats(ACTION_PASS);
            return XDP_PASS;
        }
        /* Not in whitelist - drop */
        update_stats(ACTION_DROP);
        return XDP_DROP;
    }

    /* MODE 2: Blacklist - stateless, map-controlled */
    if (config->mode == MODE_BLACKLIST) {
        rule = ip_rules_map.lookup(&src_ip);
        if (rule && rule->action == ACTION_DROP) {
            __sync_fetch_and_add(&rule->hits, 1);
            update_stats(ACTION_DROP);
            return XDP_DROP;
        }
        /* Not in blacklist - pass */
        update_stats(ACTION_PASS);
        return XDP_PASS;
    }

    /* MODE 3: Rate Limiting - minimal state, per-CPU optimized */
    if (config->mode == MODE_RATE_LIMIT) {
        /* Protocol-specific checks for obvious floods */
        if (iph->protocol == IPPROTO_TCP) {
            if (is_syn_packet(iph, data_end)) {
                if (check_rate_limit(src_ip, config->syn_flood_threshold)) {
                    update_stats(ACTION_DROP);
                    return XDP_DROP;
                }
            }
        } else if (iph->protocol == IPPROTO_UDP) {
            if (check_rate_limit(src_ip, config->udp_flood_threshold)) {
                update_stats(ACTION_DROP);
                return XDP_DROP;
            }
        } else if (iph->protocol == IPPROTO_ICMP) {
            if (check_rate_limit(src_ip, config->icmp_flood_threshold)) {
                update_stats(ACTION_DROP);
                return XDP_DROP;
            }
        }

        /* General rate limit check */
        if (check_rate_limit(src_ip, config->max_pps_per_ip)) {
            update_stats(ACTION_DROP);
            return XDP_DROP;
        }
    }

    /* MODE 4: Adaptive - combine blacklist + rate limiting */
    if (config->mode == MODE_ADAPTIVE) {
        /* First check blacklist */
        rule = ip_rules_map.lookup(&src_ip);
        if (rule && rule->action == ACTION_DROP) {
            update_stats(ACTION_DROP);
            return XDP_DROP;
        }

        /* Then apply rate limiting for obvious flood patterns */
        if (iph->protocol == IPPROTO_TCP && is_syn_packet(iph, data_end)) {
            if (check_rate_limit(src_ip, config->syn_flood_threshold)) {
                update_stats(ACTION_DROP);
                return XDP_DROP;
            }
        }
    }

    update_stats(ACTION_PASS);
    return XDP_PASS;
}
