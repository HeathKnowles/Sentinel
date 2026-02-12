#ifndef __XDP_FLOOD_FILTER_H
#define __XDP_FLOOD_FILTER_H

/* Filter modes */
#define MODE_DISABLED       0
#define MODE_WHITELIST      1
#define MODE_BLACKLIST      2
#define MODE_RATE_LIMIT     3
#define MODE_ADAPTIVE       4

/* Action types */
#define ACTION_PASS         0
#define ACTION_DROP         1

/* Configuration structure */
struct filter_config {
    u32 mode;
    u32 max_pps_per_ip;      /* Packets per second threshold */
    u32 max_pps_global;       /* Global PPS threshold */
    u32 syn_flood_threshold;  /* SYN packets per second */
    u32 udp_flood_threshold;  /* UDP packets per second */
    u32 icmp_flood_threshold; /* ICMP packets per second */
    u64 update_time;          /* Last update timestamp */
};

/* IP allow/deny list entry */
struct ip_rule {
    u32 ip_addr;
    u32 action;  /* ACTION_PASS or ACTION_DROP */
    u64 hits;
    u64 last_seen;
};

/* Per-CPU rate limiting state (stateless with periodic reset) */
struct rate_state {
    u32 pps_count;
    u64 window_start;
};

/* Statistics structure */
struct filter_stats {
    u64 total_packets;
    u64 total_dropped;
    u64 syn_flood_drops;
    u64 udp_flood_drops;
    u64 icmp_flood_drops;
    u64 rate_limit_drops;
    u64 blacklist_drops;
    u64 whitelist_pass;
};

/* Map keys */
#define CONFIG_KEY      0
#define STATS_KEY       0

#endif /* __XDP_FLOOD_FILTER_H */
