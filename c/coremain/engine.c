/* SPDX-License-Identifier: GPL-3.0-or-later */
/* 专用 CN/国外分流：配置只描述资源，执行顺序不是可配置的插件图。
 * 原始 QNAME 选择唯一上游组；包括缓存命中在内的 CN 响应均经过 nft。
 * DNS、缓存、规则、上游和 nft 的实现复用原有模块。 */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE /* O_NOFOLLOW with strict POSIX feature selection */
#endif
#include "mosdns.h"
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>

#define CONFIG_LINE_MAX 4096
#define CONFIG_FILE_MAX (1024 * 1024)
#define CONFIG_LIST_MAX 64
#define WARM_FILE_MAX (4 * 1024 * 1024)
#define WARM_ROWS_MAX 20000
/* Bound background work across distinct keys as well as in-flight jobs.
 * Foreground misses are unaffected. Failed allocation/start attempts also
 * consume a token so resource exhaustion cannot bypass the rate bound. */
#define REFRESH_BURST 8u
#define REFRESH_TOKEN_NS UINT64_C(15625000) /* 64 starts/second */

typedef enum {
    LISTEN_UDP, LISTEN_TCP, CN_FILE, CN_UPSTREAM, FOREIGN_UPSTREAM,
    CACHE_SIZE, CACHE_LAZY, CN_MARK, FOREIGN_MARK, CN_INTERFACE, FOREIGN_INTERFACE,
    CN_CONCURRENT, FOREIGN_CONCURRENT, TCP_IDLE, NFT4, NFT6, NFT_FAST,
    QUEUE_TIMEOUT, TCP_READ, TCP_WRITE, TCP_MAX, TCP_MAX_IP,
    UDP_SPORT_REUSE, UDP_SPORT_REUSE_MAX_USES, UDP_SPORT_REUSE_TTL_MS, UDP_SPORT_REUSE_POOL,
    NFT_HIT_WINDOW,
    CACHE_STALE, CACHE_STALE_CN, CACHE_STALE_ANSWER, CACHE_STALE_OVERRIDE,
    CACHE_PREFETCH, CACHE_PREFETCH_MAX, CACHE_MAX_BYTES, CACHE_FOREIGN_RESERVE,
    CACHE_WARM_FILE, CACHE_WARM_MAX, CACHE_WARM_QPS, CACHE_WARM_SAVE,
    CACHE_KEEP_FILE, CACHE_KEEP_QPS, CACHE_KEEP_PERCENT,
    STATS_FILE, STATS_INTERVAL, TUNNEL_FILE, TUNNEL_NFT4, TUNNEL_NFT6,
    CONTROL_SOCKET, NFT_OWNER_FILE, UDP_RETRY_MS, UPSTREAM_TIMEOUT_MS,
    KEY_COUNT
} config_key;
static const char *const key_names[KEY_COUNT] = {
    "listen_udp", "listen_tcp", "cn_domain_file", "cn_upstream", "foreign_upstream",
    "cache_size", "cache_lazy_ttl", "cn_mark", "foreign_mark", "cn_interface", "foreign_interface",
    "cn_concurrent", "foreign_concurrent", "tcp_idle_timeout", "nftset_ipv4", "nftset_ipv6", "nftset_fast",
    "queue_timeout_ms", "tcp_read_timeout", "tcp_write_timeout", "tcp_max_connections", "tcp_max_connections_per_ip",
    "udp_sport_reuse", "udp_sport_reuse_max_uses", "udp_sport_reuse_ttl_ms", "udp_sport_reuse_pool",
    "nftset_hit_window_ms",
    "cache_stale_ttl", "cache_stale_ttl_cn", "cache_stale_answer_ttl", "cache_stale_override",
    "cache_prefetch_percent", "cache_prefetch_max", "cache_max_bytes", "cache_foreign_reserve_percent",
    "cache_warm_file", "cache_warm_max", "cache_warm_qps", "cache_warm_save_interval",
    "cache_keep_file", "cache_keep_qps", "cache_keep_percent",
    "stats_file", "stats_interval", "tunnel_domain_file", "tunnel_nftset_ipv4", "tunnel_nftset_ipv6",
    "control_socket", "nft_owner_file", "udp_retry_ms", "upstream_timeout_ms"
};
/* 可重复（列表）键；其余键只能出现一次。 */
static bool list_key(size_t k) { return k <= FOREIGN_UPSTREAM || k == CACHE_STALE_OVERRIDE || k == TUNNEL_FILE; }
#define STALE_OVERRIDE_MAX 8
#define CUSTOM_GROUP_MAX (MD_MAX_GROUPS - 2u)
#define GROUP_NAME_MAX 16u
typedef enum {
    GF_DOMAIN_FILE, GF_UPSTREAM, GF_LISTEN_UDP, GF_LISTEN_TCP,
    GF_MARK, GF_INTERFACE, GF_CONCURRENT, GF_FILTER_AAAA,
    GF_STALE_TTL, GF_WORKERS, GF_NFT4, GF_NFT6,
    GF_MAX_TTL, GF_CACHE_NEGATIVE,
    GF_CACHE, GF_UDP_RETRY_MS, GF_UPSTREAM_TIMEOUT_MS,
    GF_COUNT
} group_field;
static const char *const group_field_names[GF_COUNT] = {
    "domain_file", "upstream", "listen_udp", "listen_tcp",
    "mark", "interface", "concurrent", "filter_aaaa",
    "stale_ttl", "workers", "nftset_ipv4", "nftset_ipv6",
    "max_ttl", "cache_negative",
    "cache", "udp_retry_ms", "upstream_timeout_ms"
};
static bool group_list_field(size_t f) { return f <= GF_LISTEN_TCP; }
typedef struct { char *text; size_t line; } config_value;
typedef struct { config_value values[CONFIG_LIST_MAX]; size_t count; } config_values;
typedef struct { char name[GROUP_NAME_MAX + 1]; size_t first_line; config_values fields[GF_COUNT]; } custom_group_config;
typedef struct {
    config_values keys[KEY_COUNT];
    custom_group_config custom[CUSTOM_GROUP_MAX];
    size_t custom_count;
    size_t last_line;
} config;
typedef struct refresh_job refresh_job;
typedef struct { md_upstream *items; size_t count; unsigned concurrent; } upstream_group;
typedef struct {
    char name[GROUP_NAME_MAX + 1];
    md_domain *domains;
    upstream_group upstream;
    md_nft *nft;
    int nft_target_id[2]; /* 0=v4, 1=v6, -1=disabled */
    bool filter_aaaa, cache_negative, cache_enabled;
    uint32_t max_ttl, udp_retry_ms, upstream_timeout_ms;
    unsigned workers; /* 0 = follow global --cpu */
    pthread_rwlock_t commit_lock;
    bool commit_lock_ok;
} routing_group;
#define NFT_TARGET_SLOTS (MD_MAX_GROUPS * 2u + 2u)
#define NFT_OWNER_CAP 8192u
#define NFT_OWNER_FILE_MAX (4u * 1024u * 1024u)
#define NFT_OWNER_ROWS_MAX 131072u
typedef struct {
    char family[5], table[128], set[128];
    unsigned mask;
    bool ipv6;
    md_nft *sample;
} nft_target_slot;
typedef struct {
    uint8_t key[16];
    uint8_t target_id, group_mask, key_bytes, used;
    uint32_t touch;
} nft_owner_entry;
typedef struct { uint32_t seconds; md_domain *domains; } stale_override;
#define KEEP_MAX 256u
#define KEEP_FILE_MAX 65536u
typedef struct {
    char line[280]; /* same key flags/type/name syntax as restart warm file */
    uint64_t next_ns;
    unsigned failures, jitter;
} keep_entry;
struct md_engine {
    md_stats *stats;
    routing_group groups[MD_MAX_GROUPS];
    size_t group_count;
    _Atomic uint32_t group_epoch[MD_MAX_GROUPS];
    md_domain *tunnel;
    md_cache *cache;
    md_nft *tunnel_nft;
    int tunnel_nft_target_id[2];
    nft_target_slot nft_targets[NFT_TARGET_SLOTS];
    size_t nft_target_count;
    nft_owner_entry *nft_owners;
    pthread_mutex_t nft_owner_lock;
    bool nft_owner_lock_ok;
    uint32_t nft_owner_touch;
    char *nft_owner_file;
    int nft_owner_fd;
    size_t nft_owner_journal_lines;
    char *control_socket;
    md_listener *listeners; size_t listener_count;
    md_server_limits limits;
    bool check, stopping, runtime_started;
    pthread_mutex_t lock;
    pthread_cond_t wake; bool wake_ok;
    refresh_job *jobs;
    uint64_t refresh_refill_ns;
    unsigned refresh_tokens;
    stale_override overrides[STALE_OVERRIDE_MAX]; size_t override_count;
    uint32_t prefetch_max, warm_max, warm_qps, warm_save, stats_interval;
    char *warm_file;
    keep_entry *keep; size_t keep_count, keep_cursor;
    uint32_t keep_qps, keep_percent;
    uint64_t keep_next_ns;
    pthread_t maintenance; bool maintenance_running;
};
struct refresh_job {
    pthread_t thread;
    md_engine *engine;
    md_packet query;
    md_dns_query qv; /* 前台请求解析结果的副本，刷新线程不再解析请求 */
    unsigned group;
    bool done, prefetch;
    refresh_job *next;
};

static int fail(char *err, const char *format, ...) {
    if (err) {
        va_list ap; va_start(ap, format); vsnprintf(err, MD_ERROR_SIZE, format, ap); va_end(ap);
    }
    return -1;
}
static int config_error(char *err, const char *path, size_t line, const char *detail) {
    char copy[MD_ERROR_SIZE];
    snprintf(copy, sizeof(copy), "%s", detail);
    return fail(err, "%s:%zu: %s", path, line, copy);
}
static bool space(unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f'; }
static char *trim(char *text) {
    while (space((unsigned char)*text)) text++;
    size_t n = strlen(text);
    while (n && space((unsigned char)text[n-1])) text[--n] = 0;
    return text;
}
static void config_free(config *c) {
    for (size_t k = 0; k < KEY_COUNT; k++)
        for (size_t i = 0; i < c->keys[k].count; i++) free(c->keys[k].values[i].text);
    for (size_t g = 0; g < c->custom_count; g++)
        for (size_t f = 0; f < GF_COUNT; f++)
            for (size_t i = 0; i < c->custom[g].fields[f].count; i++)
                free(c->custom[g].fields[f].values[i].text);
}
static bool valid_group_name(const char *s) {
    size_t n = strlen(s);
    if (!n || n > GROUP_NAME_MAX) return false;
    unsigned char first = (unsigned char)s[0];
    if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9'))) return false;
    for (size_t i = 1; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    }
    return true;
}
static int parse_group_line(config *c, const char *key, const char *value, const char *path, size_t line, char *err) {
    const char *rest = key + 6; /* skip "group." */
    const char *dot = strchr(rest, '.');
    if (!dot || dot == rest || !dot[1] || strchr(dot + 1, '.'))
        return config_error(err, path, line, "expected group.<name>.<field>");
    size_t name_len = (size_t)(dot - rest);
    if (name_len > GROUP_NAME_MAX)
        return config_error(err, path, line, "group name exceeds 16 bytes");
    char name[GROUP_NAME_MAX + 1];
    memcpy(name, rest, name_len); name[name_len] = 0;
    if (!valid_group_name(name))
        return config_error(err, path, line, "invalid group name (1..16 bytes, [a-z0-9][a-z0-9_-]*)");
    if (!strcmp(name, "cn") || !strcmp(name, "foreign"))
        return config_error(err, path, line, "cn and foreign use top-level keys");
    const char *field = dot + 1;
    size_t f;
    for (f = 0; f < GF_COUNT; f++) if (!strcmp(field, group_field_names[f])) break;
    if (f == GF_COUNT) return config_error(err, path, line, "unknown group field");
    size_t g;
    for (g = 0; g < c->custom_count; g++) if (!strcmp(c->custom[g].name, name)) break;
    if (g == c->custom_count) {
        if (c->custom_count >= CUSTOM_GROUP_MAX)
            return config_error(err, path, line, "custom groups exceed 6");
        g = c->custom_count++;
        strcpy(c->custom[g].name, name);
        c->custom[g].first_line = line;
    }
    config_values *v = &c->custom[g].fields[f];
    if ((!group_list_field(f) && v->count) || v->count == CONFIG_LIST_MAX)
        return config_error(err, path, line, !group_list_field(f) ? "duplicate single-value group field" : "group list exceeds 64 entries");
    char *copy = strdup(value);
    if (!copy) return config_error(err, path, line, "out of memory");
    v->values[v->count++] = (config_value){copy, line};
    return 0;
}
static int parse_line(config *c, char *text, const char *path, size_t line, char *err) {
    char *key = trim(text);
    if (!*key || *key == '#') return 0;
    char *equal = strchr(key, '=');
    if (!equal) return config_error(err, path, line, "expected key=value");
    *equal = 0; key = trim(key); char *value = trim(equal + 1);
    if (!*value) return config_error(err, path, line, "empty value");
    if (!strncmp(key, "group.", 6)) return parse_group_line(c, key, value, path, line, err);
    size_t k;
    for (k = 0; k < KEY_COUNT; k++) if (!strcmp(key, key_names[k])) break;
    if (k == KEY_COUNT) return config_error(err, path, line, "unknown configuration key");
    config_values *v = &c->keys[k];
    if ((!list_key(k) && v->count) || v->count == CONFIG_LIST_MAX)
        return config_error(err, path, line, !list_key(k) ? "duplicate single-value key" : "list exceeds 64 entries");
    char *copy = strdup(value);
    if (!copy) return config_error(err, path, line, "out of memory");
    v->values[v->count++] = (config_value){copy, line};
    return 0;
}
/* Bounded byte reader: no getline allocation and no strlen before NUL validation.
 * Only whole-line comments; '#' and ';' inside a value remain literal bytes. */
static int config_read(config *c, const char *path, char *err) {
    FILE *f = fopen(path, "rb");
    if (!f) { char detail[MD_ERROR_SIZE]; snprintf(detail, sizeof(detail), "read config: %s", strerror(errno)); return config_error(err, path, 1, detail); }
    char line[CONFIG_LINE_MAX + 1]; size_t used = 0, total = 0, number = 1;
    int ch, rc = -1;
    while ((ch = fgetc(f)) != EOF) {
        if (++total > CONFIG_FILE_MAX) { config_error(err, path, number, "configuration exceeds 1 MiB"); goto done; }
        if (!ch) { config_error(err, path, number, "embedded NUL"); goto done; }
        if (ch == '\n') {
            line[used] = 0;
            if (parse_line(c, line, path, number, err)) goto done;
            used = 0; number++; continue;
        }
        if ((ch < 32 && !space((unsigned char)ch)) || ch == 127) { config_error(err, path, number, "invalid control character"); goto done; }
        if (used == CONFIG_LINE_MAX) { config_error(err, path, number, "line exceeds 4096 bytes"); goto done; }
        line[used++] = (char)ch;
    }
    if (ferror(f)) { config_error(err, path, number, "configuration read failed"); goto done; }
    line[used] = 0;
    if (used && parse_line(c, line, path, number, err)) goto done;
    c->last_line = number; rc = 0;
done:
    fclose(f); return rc;
}
static const char *value(const config *c, config_key key) {
    return c->keys[key].count ? c->keys[key].values[0].text : "";
}
static size_t key_line(const config *c, config_key key) {
    return c->keys[key].count ? c->keys[key].values[0].line : c->last_line;
}
/* No signs, octal, trailing garbage, or unchecked integer overflow. Hex marks
 * only; decimal leading zeros remain decimal. */
static int number(const char *s, uint32_t max, bool hex, uint32_t *out) {
    unsigned base = 10; uint32_t result = 0;
    if (hex && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    if (!*s) return -1;
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s; unsigned digit;
        if (ch >= '0' && ch <= '9') digit = ch - '0';
        else if (base == 16 && ch >= 'a' && ch <= 'f') digit = ch - 'a' + 10;
        else if (base == 16 && ch >= 'A' && ch <= 'F') digit = ch - 'A' + 10;
        else return -1;
        if (digit >= base || digit > max || result > (max-digit)/base) return -1;
        result = result * base + digit;
    }
    *out = result; return 0;
}
static int config_number(const config *c, config_key key, uint32_t fallback, uint32_t min, uint32_t max, bool hex, uint32_t *out, const char *path, char *err) {
    if (!c->keys[key].count) { *out = fallback; return 0; }
    if (number(value(c, key), max, hex, out) || *out < min) {
        char detail[160]; snprintf(detail, sizeof(detail), "invalid number for %s (range %u..%u)", key_names[key], min, max);
        return config_error(err, path, key_line(c, key), detail);
    }
    return 0;
}
static int values_number(const config_values *v, const char *label, uint32_t fallback, uint32_t min, uint32_t max, bool hex, uint32_t *out, const char *path, size_t last_line, char *err) {
    if (!v->count) { *out = fallback; return 0; }
    if (number(v->values[0].text, max, hex, out) || *out < min) {
        char detail[160]; snprintf(detail, sizeof(detail), "invalid number for %s (range %u..%u)", label, min, max);
        return config_error(err, path, v->values[0].line ? v->values[0].line : last_line, detail);
    }
    return 0;
}
static int check_interface(const char *device, const char *path, size_t line, char *err) {
    if (strlen(device) >= 64 || strpbrk(device, " /\\\t\r\n\v\f"))
        return config_error(err, path, line, "invalid interface (1..63 bytes, no whitespace or slash)");
    for (const unsigned char *p = (const unsigned char *)device; *p; p++)
        if (*p < 33 || *p > 126) return config_error(err, path, line, "interface must use printable ASCII");
    return 0;
}
static int init_upstream_group(upstream_group *group, const config_values *addresses, uint32_t mark, const char *device, uint32_t concurrent, uint32_t udp_retry_ms, uint32_t timeout_ms, const char *path, size_t line, char *err) {
    group->count = addresses->count; group->concurrent = concurrent;
    group->items = calloc(group->count, sizeof(*group->items));
    if (!group->items) return config_error(err, path, line, "out of memory");
    for (size_t i = 0; i < group->count; i++) {
        const config_value *v = &addresses->values[i];
        if (md_upstream_init(&group->items[i], v->text, NULL, mark, device, err))
            return config_error(err, path, v->line, err);
        group->items[i].udp_retry_ms = udp_retry_ms;
        group->items[i].timeout_ms = timeout_ms;
    }
    return 0;
}
static int build_upstreams(md_engine *e, const config *c, bool foreign, uint32_t udp_retry_ms, uint32_t timeout_ms, const char *path, char *err) {
    config_key addresses = foreign ? FOREIGN_UPSTREAM : CN_UPSTREAM;
    config_key mark_key = foreign ? FOREIGN_MARK : CN_MARK;
    config_key device_key = foreign ? FOREIGN_INTERFACE : CN_INTERFACE;
    config_key concurrent_key = foreign ? FOREIGN_CONCURRENT : CN_CONCURRENT;
    const char *device = value(c, device_key); uint32_t mark, concurrent;
    if (config_number(c, mark_key, 0, 0, UINT32_MAX, true, &mark, path, err) ||
        config_number(c, concurrent_key, 1, 1, 3, false, &concurrent, path, err)) return -1;
    if (check_interface(device, path, key_line(c, device_key), err)) return -1;
    routing_group *g = &e->groups[foreign ? 1 : 0];
    g->udp_retry_ms = udp_retry_ms;
    g->upstream_timeout_ms = timeout_ms;
    return init_upstream_group(&g->upstream, &c->keys[addresses], mark, device, concurrent, udp_retry_ms, timeout_ms, path, key_line(c, addresses), err);
}
static int append_listeners(md_engine *e, size_t *n, const config_values *list, bool tcp, size_t entry, uint32_t idle, const char *path, char *err) {
    for (size_t i = 0; i < list->count; i++) {
        const config_value *v = &list->values[i];
        struct sockaddr_storage addr; socklen_t len;
        if (strlen(v->text) >= sizeof(e->listeners[*n].listen) ||
            (v->text[0] == ':' && !strchr(v->text+1, ':')) ||
            md_parse_address(v->text, 53, &addr, &len, err))
            return config_error(err, path, v->line, "invalid numeric listener address");
        if ((addr.ss_family == AF_INET && !((struct sockaddr_in *)&addr)->sin_port) ||
            (addr.ss_family == AF_INET6 && !((struct sockaddr_in6 *)&addr)->sin6_port))
            return config_error(err, path, v->line, "listener port must be nonzero");
        for (size_t j = 0; j < *n; j++) if (e->listeners[j].tcp == tcp) {
            struct sockaddr_storage previous; socklen_t previous_len;
            if (!md_parse_address(e->listeners[j].listen, 53, &previous, &previous_len, err) &&
                len == previous_len && !memcmp(&addr, &previous, len))
                return config_error(err, path, v->line, "duplicate listener address");
        }
        strcpy(e->listeners[*n].listen, v->text);
        e->listeners[*n].tcp = tcp; e->listeners[*n].idle_timeout = idle;
        e->listeners[(*n)++].entry = entry;
    }
    return 0;
}
static int build_listeners(md_engine *e, const config *c, const char *path, char *err) {
    uint32_t idle;
    if (config_number(c, TCP_IDLE, 30, 1, 86400, false, &idle, path, err)) return -1;
    e->listener_count = c->keys[LISTEN_UDP].count + c->keys[LISTEN_TCP].count;
    for (size_t g = 0; g < c->custom_count; g++)
        e->listener_count += c->custom[g].fields[GF_LISTEN_UDP].count + c->custom[g].fields[GF_LISTEN_TCP].count;
    if (e->listener_count > 64) return config_error(err, path, c->last_line, "combined UDP/TCP listener count exceeds 64");
    e->listeners = calloc(e->listener_count, sizeof(*e->listeners));
    if (!e->listeners) return config_error(err, path, c->last_line, "out of memory");
    size_t n = 0;
    if (append_listeners(e, &n, &c->keys[LISTEN_UDP], false, 0, idle, path, err) ||
        append_listeners(e, &n, &c->keys[LISTEN_TCP], true, 0, idle, path, err)) return -1;
    for (size_t g = 0; g < c->custom_count; g++) {
        if (append_listeners(e, &n, &c->custom[g].fields[GF_LISTEN_UDP], false, 2 + g, idle, path, err) ||
            append_listeners(e, &n, &c->custom[g].fields[GF_LISTEN_TCP], true, 2 + g, idle, path, err)) return -1;
    }
    /* 排队超过 queue_timeout_ms 的任务不再访问上游；TCP 一帧须在读期限内收完，
     * 一个回复须在写期限内写完；连接数超限时淘汰最久无活动的空闲连接。 */
    uint32_t queue, read, write, total, per_ip;
    if (config_number(c, QUEUE_TIMEOUT, 2000, 0, 60000, false, &queue, path, err) ||
        config_number(c, TCP_READ, 5, 1, 300, false, &read, path, err) ||
        config_number(c, TCP_WRITE, 10, 1, 300, false, &write, path, err) ||
        config_number(c, TCP_MAX, 128, 1, 1024, false, &total, path, err) ||
        config_number(c, TCP_MAX_IP, 32, 1, 1024, false, &per_ip, path, err)) return -1;
    e->limits = (md_server_limits){queue, read, write, total, per_ip};
    return 0;
}
/* Validate one address family per key rather than permitting the generic nft
 * parser's second specification/last-wins behavior or zero-mask shorthand. */
static int validate_nft(const char *s, bool ipv6, char *err) {
    char copy[512];
    if (strlen(s) >= sizeof(copy) || strpbrk(s, " \t\r\n\v\f")) return fail(err, "invalid nftset specification");
    strcpy(copy, s); char *parts[5], *p = copy;
    for (unsigned i = 0; i < 5; i++) {
        parts[i] = p; char *comma = strchr(p, ',');
        if ((i < 4 && !comma) || (i == 4 && comma)) return fail(err, "nftset requires family,table,set,address_type,mask");
        if (comma) { *comma = 0; p = comma + 1; }
    }
    uint32_t mask;
    if ((strcmp(parts[0], "inet") && strcmp(parts[0], ipv6 ? "ip6" : "ip")) ||
        strcmp(parts[3], ipv6 ? "ipv6_addr" : "ipv4_addr") ||
        number(parts[4], ipv6 ? 128 : 32, false, &mask) || !mask)
        return fail(err, "nftset family/type/mask does not match key");
    md_nft *test = md_nft_new(s, err);
    if (!test) return -1;
    md_nft_free(test); return 0;
}
/* 缓存策略键：新键全部默认关闭/不改变旧行为（见 docs/fixed-splitter.md）。 */
static int keep_load(md_engine *e, const char *path, char *err);
static int build_cache(md_engine *e, const config *c, uint32_t capacity, uint32_t lazy, const char *path, char *err) {
    uint32_t stale, stale_cn, answer, prefetch, prefetch_max, max_bytes, reserve, warm_max, warm_qps, warm_save;
    if (config_number(c, CACHE_STALE, 0, 0, 86400, false, &stale, path, err) ||
        config_number(c, CACHE_STALE_CN, 0, 0, 86400, false, &stale_cn, path, err) ||
        config_number(c, CACHE_STALE_ANSWER, 0, 1, 300, false, &answer, path, err) ||
        config_number(c, CACHE_PREFETCH, 0, 0, 50, false, &prefetch, path, err) ||
        config_number(c, CACHE_PREFETCH_MAX, 8, 1, 64, false, &prefetch_max, path, err) ||
        config_number(c, CACHE_MAX_BYTES, 0, 0, UINT32_MAX, false, &max_bytes, path, err) ||
        config_number(c, CACHE_FOREIGN_RESERVE, 0, 0, 90, false, &reserve, path, err) ||
        config_number(c, CACHE_WARM_MAX, 512, 1, 10000, false, &warm_max, path, err) ||
        config_number(c, CACHE_WARM_QPS, 10, 1, 100, false, &warm_qps, path, err) ||
        config_number(c, CACHE_WARM_SAVE, 600, 30, 86400, false, &warm_save, path, err)) return -1;
    for (config_key k = CACHE_STALE; k <= CACHE_WARM_SAVE; k++)
        if (c->keys[k].count && !capacity) {
            char detail[128]; snprintf(detail, sizeof(detail), "%s requires nonzero cache_size", key_names[k]);
            return config_error(err, path, key_line(c, k), detail);
        }
    if (lazy && (c->keys[CACHE_STALE].count || c->keys[CACHE_STALE_CN].count || c->keys[CACHE_STALE_OVERRIDE].count))
        return config_error(err, path, key_line(c, CACHE_LAZY), "cache_lazy_ttl (legacy total retention) cannot be combined with cache_stale_ttl/cache_stale_ttl_cn/cache_stale_override");
    if (max_bytes && max_bytes < 4096)
        return config_error(err, path, key_line(c, CACHE_MAX_BYTES), "cache_max_bytes must be 0 or at least 4096");
    for (config_key k = CACHE_WARM_MAX; k <= CACHE_WARM_SAVE; k++)
        if (c->keys[k].count && !c->keys[CACHE_WARM_FILE].count) {
            char detail[128]; snprintf(detail, sizeof(detail), "%s requires cache_warm_file", key_names[k]);
            return config_error(err, path, key_line(c, k), detail);
        }
    if (c->keys[CACHE_PREFETCH_MAX].count && !prefetch)
        return config_error(err, path, key_line(c, CACHE_PREFETCH_MAX), "cache_prefetch_max requires cache_prefetch_percent");
    const config_values *ov = &c->keys[CACHE_STALE_OVERRIDE];
    if (ov->count > STALE_OVERRIDE_MAX) return config_error(err, path, ov->values[STALE_OVERRIDE_MAX].line, "cache_stale_override exceeds 8 entries");
    for (size_t i = 0; i < ov->count; i++) {
        char copy[CONFIG_LINE_MAX + 1]; snprintf(copy, sizeof(copy), "%s", ov->values[i].text);
        char *colon = strchr(copy, ':'); uint32_t sec;
        if (!colon || !colon[1]) return config_error(err, path, ov->values[i].line, "cache_stale_override expects <seconds>:<domain file>");
        *colon = 0;
        if (number(copy, 86400, false, &sec)) return config_error(err, path, ov->values[i].line, "invalid cache_stale_override seconds (range 0..86400)");
        stale_override *o = &e->overrides[e->override_count];
        if (!(o->domains = md_domain_new())) return config_error(err, path, ov->values[i].line, "out of memory");
        o->seconds = sec; e->override_count++;
        if (md_domain_load(o->domains, colon + 1, err)) return config_error(err, path, ov->values[i].line, err);
    }
    const char *warm = value(c, CACHE_WARM_FILE);
    if (*warm && (strlen(warm) > 1000 || strpbrk(warm, "\t\r\n")))
        return config_error(err, path, key_line(c, CACHE_WARM_FILE), "invalid cache_warm_file path");
    if (*warm && !(e->warm_file = strdup(warm))) return config_error(err, path, key_line(c, CACHE_WARM_FILE), "out of memory");
    e->prefetch_max = prefetch_max; e->warm_max = warm_max; e->warm_qps = warm_qps; e->warm_save = warm_save;
    if (config_number(c, CACHE_KEEP_QPS, 2, 1, 2, false, &e->keep_qps, path, err) ||
        config_number(c, CACHE_KEEP_PERCENT, 10, 1, 50, false, &e->keep_percent, path, err)) return -1;
    for (config_key k = CACHE_KEEP_FILE; k <= CACHE_KEEP_PERCENT; k++) {
        if (c->keys[k].count && (!capacity || !c->keys[CACHE_KEEP_FILE].count))
            return config_error(err, path, key_line(c, k), "cache_keep_* requires cache_keep_file and nonzero cache_size");
    }
    const char *keep = value(c, CACHE_KEEP_FILE);
    if (*keep) {
        struct stat ks, ws;
        if (*warm && (!strcmp(keep, warm) || (!stat(keep, &ks) && !stat(warm, &ws) &&
            ks.st_dev == ws.st_dev && ks.st_ino == ws.st_ino)))
            return config_error(err, path, key_line(c, CACHE_KEEP_FILE), "fixed keep list must differ from writable cache_warm_file");
        if (keep_load(e, keep, err)) return config_error(err, path, key_line(c, CACHE_KEEP_FILE), err);
        if (e->keep_count > capacity / 2)
            return config_error(err, path, key_line(c, CACHE_KEEP_FILE), "fixed keep list exceeds half of cache_size");
    }
    md_cache_options o = {0};
    o.lazy_ttl = lazy; o.stale_ttl[MD_CACHE_CN] = stale_cn; o.stale_ttl[MD_CACHE_FOREIGN] = stale;
    for (size_t g = 0; g < c->custom_count; g++) {
        const config_values *sv = &c->custom[g].fields[GF_STALE_TTL];
        if (sv->count) {
            if (lazy) return config_error(err, path, sv->values[0].line, "cache_lazy_ttl cannot be combined with group stale_ttl");
            uint32_t gstale;
            if (values_number(sv, "group stale_ttl", stale, 0, 86400, false, &gstale, path, c->last_line, err)) return -1;
            o.stale_ttl[2 + g] = gstale;
        } else {
            o.stale_ttl[2 + g] = stale;
        }
    }
    o.stale_answer_ttl = answer; o.max_bytes = max_bytes; o.foreign_reserve_percent = reserve; o.prefetch_percent = prefetch;
    for (size_t g = 0; g < e->group_count; g++)
        o.no_negative_cache[g] = !e->groups[g].cache_negative;
    if (capacity && !e->check && !(e->cache = md_cache_new_ex(capacity, &o)))
        return config_error(err, path, key_line(c, CACHE_SIZE), "cannot allocate cache");
    return 0;
}
static int build_custom_group(md_engine *e, const custom_group_config *gc, size_t idx, uint32_t capacity, uint32_t def_retry_ms, uint32_t def_timeout_ms, const char *path, size_t last_line, char *err) {
    routing_group *g = &e->groups[idx];
    strcpy(g->name, gc->name);
    if (!gc->fields[GF_UPSTREAM].count)
        return config_error(err, path, gc->first_line, "group requires at least one upstream");
    if (!gc->fields[GF_DOMAIN_FILE].count && !gc->fields[GF_LISTEN_UDP].count && !gc->fields[GF_LISTEN_TCP].count)
        return config_error(err, path, gc->first_line, "group requires domain_file or listen_udp/listen_tcp");
    if (gc->fields[GF_STALE_TTL].count && !capacity)
        return config_error(err, path, gc->fields[GF_STALE_TTL].values[0].line, "group stale_ttl requires nonzero cache_size");
    uint32_t mark, concurrent, filter_aaaa, workers, max_ttl, cache_negative, cache_enabled, retry_ms, timeout_ms;
    if (values_number(&gc->fields[GF_MARK], "group mark", 0, 0, UINT32_MAX, true, &mark, path, last_line, err) ||
        values_number(&gc->fields[GF_CONCURRENT], "group concurrent", 1, 1, 3, false, &concurrent, path, last_line, err) ||
        values_number(&gc->fields[GF_FILTER_AAAA], "group filter_aaaa", 0, 0, 1, false, &filter_aaaa, path, last_line, err) ||
        values_number(&gc->fields[GF_WORKERS], "group workers", 0, 1, 16, false, &workers, path, last_line, err) ||
        values_number(&gc->fields[GF_MAX_TTL], "group max_ttl", 0, 0, 86400, false, &max_ttl, path, last_line, err) ||
        values_number(&gc->fields[GF_CACHE_NEGATIVE], "group cache_negative", 1, 0, 1, false, &cache_negative, path, last_line, err) ||
        values_number(&gc->fields[GF_CACHE], "group cache", 1, 0, 1, false, &cache_enabled, path, last_line, err) ||
        values_number(&gc->fields[GF_UDP_RETRY_MS], "group udp_retry_ms", def_retry_ms, 50, 5000, false, &retry_ms, path, last_line, err) ||
        values_number(&gc->fields[GF_UPSTREAM_TIMEOUT_MS], "group upstream_timeout_ms", def_timeout_ms, 500, 15000, false, &timeout_ms, path, last_line, err)) return -1;
    if (!cache_enabled) {
        if (gc->fields[GF_STALE_TTL].count)
            return config_error(err, path, gc->fields[GF_STALE_TTL].values[0].line, "group stale_ttl requires group cache=1");
        if (gc->fields[GF_CACHE_NEGATIVE].count)
            return config_error(err, path, gc->fields[GF_CACHE_NEGATIVE].values[0].line, "group cache_negative requires group cache=1");
    }
    if (gc->fields[GF_CACHE_NEGATIVE].count && !capacity)
        return config_error(err, path, gc->fields[GF_CACHE_NEGATIVE].values[0].line, "group cache_negative requires nonzero cache_size");
    const char *device = gc->fields[GF_INTERFACE].count ? gc->fields[GF_INTERFACE].values[0].text : "";
    size_t dev_line = gc->fields[GF_INTERFACE].count ? gc->fields[GF_INTERFACE].values[0].line : gc->first_line;
    if (check_interface(device, path, dev_line, err)) return -1;
    if (init_upstream_group(&g->upstream, &gc->fields[GF_UPSTREAM], mark, device, concurrent, retry_ms, timeout_ms, path, gc->fields[GF_UPSTREAM].values[0].line, err)) return -1;
    g->filter_aaaa = filter_aaaa != 0;
    g->cache_negative = cache_negative != 0;
    g->cache_enabled = cache_enabled != 0;
    g->max_ttl = max_ttl;
    g->udp_retry_ms = retry_ms;
    g->upstream_timeout_ms = timeout_ms;
    g->workers = workers;
    if (gc->fields[GF_DOMAIN_FILE].count) {
        if (!(g->domains = md_domain_new())) return config_error(err, path, gc->fields[GF_DOMAIN_FILE].values[0].line, "out of memory");
        for (size_t i = 0; i < gc->fields[GF_DOMAIN_FILE].count; i++) {
            const config_value *v = &gc->fields[GF_DOMAIN_FILE].values[i];
            if (md_domain_load(g->domains, v->text, err)) return config_error(err, path, v->line, err);
        }
    }
    char nft[1025] = "";
    for (unsigned k = GF_NFT4; k <= GF_NFT6; k++) if (gc->fields[k].count) {
        const config_value *v = &gc->fields[k].values[0];
        if (validate_nft(v->text, k == GF_NFT6, err)) return config_error(err, path, v->line, err);
        if (*nft) strcat(nft, " ");
        strcat(nft, v->text);
    }
    if (*nft && !(g->nft = md_nft_new(nft, err))) return config_error(err, path, gc->first_line, err);
    return 0;
}
static bool valid_control_socket(const char *s) {
    size_t n = strlen(s);
    if (s[0] != '/' || n < 2 || n > 100) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 33 || c > 126) return false;
    }
    return true;
}
static int register_nft_target(md_engine *e, md_nft *n, bool ipv6) {
    char family[5], table[128], set[128]; unsigned mask = 0;
    if (!md_nft_target_info(n, ipv6, family, table, set, &mask)) return -1;
    for (size_t i = 0; i < e->nft_target_count; i++) {
        nft_target_slot *s = &e->nft_targets[i];
        if (s->ipv6 == ipv6 && s->mask == mask && !strcmp(s->family, family) &&
            !strcmp(s->table, table) && !strcmp(s->set, set)) return (int)i;
    }
    if (e->nft_target_count >= NFT_TARGET_SLOTS) return -1;
    nft_target_slot *s = &e->nft_targets[e->nft_target_count];
    memcpy(s->family, family, 5);
    memcpy(s->table, table, 128);
    memcpy(s->set, set, 128);
    s->mask = mask; s->ipv6 = ipv6; s->sample = n;
    return (int)(e->nft_target_count++);
}
static int build_config(md_engine *e, const config *c, const char *path, char *err) {
    strcpy(e->groups[0].name, "cn");
    strcpy(e->groups[1].name, "foreign");
    e->group_count = 2 + c->custom_count;
    e->tunnel_nft_target_id[0] = e->tunnel_nft_target_id[1] = -1;
    for (size_t g = 0; g < MD_MAX_GROUPS; g++) {
        atomic_init(&e->group_epoch[g], 1);
        e->groups[g].cache_negative = true;
        e->groups[g].cache_enabled = true;
        e->groups[g].udp_retry_ms = 1000u;
        e->groups[g].upstream_timeout_ms = 5000u;
        e->groups[g].nft_target_id[0] = e->groups[g].nft_target_id[1] = -1;
        if (pthread_rwlock_init(&e->groups[g].commit_lock, NULL))
            return config_error(err, path, 1, "cannot initialize group commit lock");
        e->groups[g].commit_lock_ok = true;
    }
    if (!c->keys[LISTEN_UDP].count && !c->keys[LISTEN_TCP].count)
        return config_error(err, path, c->last_line, "at least one listen_udp or listen_tcp is required");
    for (config_key k = CN_FILE; k <= FOREIGN_UPSTREAM; k++) if (!c->keys[k].count) {
        char detail[128]; snprintf(detail, sizeof(detail), "%s is required", key_names[k]);
        return config_error(err, path, c->last_line, detail);
    }
    uint32_t capacity, lazy;
    if (config_number(c, CACHE_SIZE, 1024, 0, 10000000, false, &capacity, path, err) ||
        config_number(c, CACHE_LAZY, 0, 0, UINT32_MAX, false, &lazy, path, err)) return -1;
    if (!capacity && lazy) return config_error(err, path, key_line(c, CACHE_LAZY), "cache_lazy_ttl requires nonzero cache_size");
    const char *ctrl = value(c, CONTROL_SOCKET);
    if (*ctrl) {
        if (!valid_control_socket(ctrl))
            return config_error(err, path, key_line(c, CONTROL_SOCKET), "control_socket requires absolute path (2..100 printable non-space bytes)");
        if (!(e->control_socket = strdup(ctrl)))
            return config_error(err, path, key_line(c, CONTROL_SOCKET), "out of memory");
    }
    uint32_t def_retry_ms, def_timeout_ms;
    if (config_number(c, UDP_RETRY_MS, 1000, 50, 5000, false, &def_retry_ms, path, err) ||
        config_number(c, UPSTREAM_TIMEOUT_MS, 5000, 500, 15000, false, &def_timeout_ms, path, err)) return -1;
    if (build_upstreams(e, c, false, def_retry_ms, def_timeout_ms, path, err) ||
        build_upstreams(e, c, true, def_retry_ms, def_timeout_ms, path, err) ||
        build_listeners(e, c, path, err)) return -1;
    for (size_t g = 0; g < c->custom_count; g++)
        if (build_custom_group(e, &c->custom[g], 2 + g, capacity, def_retry_ms, def_timeout_ms, path, c->last_line, err)) return -1;
    char nft[1025] = "";
    for (config_key k = NFT4; k <= NFT6; k++) if (c->keys[k].count) {
        if (validate_nft(value(c, k), k == NFT6, err)) return config_error(err, path, key_line(c, k), err);
        if (*nft) strcat(nft, " ");
        strcat(nft, value(c, k));
    }
    if (*nft && !(e->groups[0].nft = md_nft_new(nft, err))) return config_error(err, path, key_line(c, NFT4), err);
    /* Explicit tunnel domains override CN classification, but use a separate
     * address set. Both resources are opt-in and immutable until restart. */
    bool tunnel_domains = c->keys[TUNNEL_FILE].count != 0;
    bool tunnel_targets = c->keys[TUNNEL_NFT4].count || c->keys[TUNNEL_NFT6].count;
    if (tunnel_domains != tunnel_targets)
        return config_error(err, path, c->last_line, "tunnel_domain_file and tunnel_nftset target must be configured together");
    if (tunnel_domains) {
        if (!(e->tunnel = md_domain_new())) return fail(err, "out of memory");
        for (size_t i = 0; i < c->keys[TUNNEL_FILE].count; i++) {
            const config_value *v = &c->keys[TUNNEL_FILE].values[i];
            if (md_domain_load(e->tunnel, v->text, err)) return config_error(err, path, v->line, err);
        }
        nft[0] = 0;
        for (config_key k = TUNNEL_NFT4; k <= TUNNEL_NFT6; k++) if (c->keys[k].count) {
            if (validate_nft(value(c, k), k == TUNNEL_NFT6, err)) return config_error(err, path, key_line(c, k), err);
            if (*nft) strcat(nft, " ");
            strcat(nft, value(c, k));
        }
        if (!(e->tunnel_nft = md_nft_new(nft, err))) return config_error(err, path, c->last_line, err);
    }
    bool any_nft = e->tunnel_nft != NULL;
    for (size_t g = 0; g < e->group_count; g++) if (e->groups[g].nft) any_nft = true;
    const char *owner_path = value(c, NFT_OWNER_FILE);
    if (*owner_path) {
        if (!any_nft)
            return config_error(err, path, key_line(c, NFT_OWNER_FILE), "nft_owner_file requires a target");
        size_t len = strlen(owner_path);
        if (owner_path[0] != '/' || len < 2 || len > 1000 || strpbrk(owner_path, "\t\r\n"))
            return config_error(err, path, key_line(c, NFT_OWNER_FILE), "nft_owner_file requires absolute path (2..1000 bytes)");
        if (!(e->nft_owner_file = strdup(owner_path)))
            return config_error(err, path, key_line(c, NFT_OWNER_FILE), "out of memory");
    }
    uint32_t fast;
    if (config_number(c, NFT_FAST, 0, 0, 1, false, &fast, path, err)) return -1;
    if (fast && !any_nft)
        return config_error(err, path, key_line(c, NFT_FAST), "nftset_fast requires a target");
    if (fast) {
        for (size_t g = 0; g < e->group_count; g++)
            if (e->groups[g].nft && md_nft_enable_fast(e->groups[g].nft, err))
                return config_error(err, path, key_line(c, NFT_FAST), err);
        if (e->tunnel_nft && md_nft_enable_fast(e->tunnel_nft, err))
            return config_error(err, path, key_line(c, NFT_FAST), err);
    }
    /* 热命中跳过窗口：默认 1000 ms，0 关闭（每次 CN 命中都核对/写入内核）。 */
    uint32_t hit_window;
    if (config_number(c, NFT_HIT_WINDOW, 1000, 0, 10000, false, &hit_window, path, err)) return -1;
    if (c->keys[NFT_HIT_WINDOW].count && !any_nft)
        return config_error(err, path, key_line(c, NFT_HIT_WINDOW), "nftset_hit_window_ms requires a target");
    for (size_t g = 0; g < e->group_count; g++) {
        if (e->groups[g].nft) {
            md_nft_set_hit_window(e->groups[g].nft, hit_window);
            /* Read-only GETSET: warn (never fail) about interval targets lacking auto-merge. */
            md_nft_audit(e->groups[g].nft);
        }
    }
    if (e->tunnel_nft) { md_nft_set_hit_window(e->tunnel_nft, hit_window); md_nft_audit(e->tunnel_nft); }
    if (any_nft && !e->check) {
        if (pthread_mutex_init(&e->nft_owner_lock, NULL))
            return config_error(err, path, c->last_line, "cannot initialize nft ownership lock");
        e->nft_owner_lock_ok = true;
        e->nft_owners = calloc(NFT_OWNER_CAP, sizeof(*e->nft_owners));
        if (!e->nft_owners)
            return config_error(err, path, c->last_line, "out of memory for nft ownership table");
        for (size_t g = 0; g < e->group_count; g++) {
            if (e->groups[g].nft) {
                e->groups[g].nft_target_id[0] = register_nft_target(e, e->groups[g].nft, false);
                e->groups[g].nft_target_id[1] = register_nft_target(e, e->groups[g].nft, true);
            }
        }
        if (e->tunnel_nft) {
            e->tunnel_nft_target_id[0] = register_nft_target(e, e->tunnel_nft, false);
            e->tunnel_nft_target_id[1] = register_nft_target(e, e->tunnel_nft, true);
        }
    }
    e->groups[0].domains = md_domain_new();
    if (!e->groups[0].domains) return config_error(err, path, key_line(c, CN_FILE), "out of memory");
    /* check reads actual rule files and compiles PCRE2, but never opens a
     * listener/upstream connection or changes kernel state; the only nft access
     * is the read-only metadata warning above.
     * A named IPv6 scope is resolved against the host interface list. */
    for (size_t i = 0; i < c->keys[CN_FILE].count; i++) {
        const config_value *v = &c->keys[CN_FILE].values[i];
        if (md_domain_load(e->groups[0].domains, v->text, err)) return config_error(err, path, v->line, err);
    }
    if (build_cache(e, c, capacity, lazy, path, err)) return -1;
    uint32_t stats_interval;
    if (config_number(c, STATS_INTERVAL, 60, 5, 3600, false, &stats_interval, path, err)) return -1;
    const char *stats_path = value(c, STATS_FILE);
    if (*stats_path) {
        size_t len = strlen(stats_path);
        if (stats_path[0] != '/' || len < 6 || len > 1000 || strcmp(stats_path + len - 5, ".json"))
            return config_error(err, path, key_line(c, STATS_FILE), "stats_file requires absolute .json path (max 1000 bytes)");
        if (!e->check && !(e->stats = md_stats_new(stats_path, stats_interval, e->cache, err)))
            return config_error(err, path, key_line(c, STATS_FILE), err);
        if (e->stats && md_stats_set_engine(e->stats, e))
            return config_error(err, path, key_line(c, STATS_FILE), "cannot bind engine groups to stats");
    } else if (c->keys[STATS_INTERVAL].count)
        return config_error(err, path, key_line(c, STATS_INTERVAL), "stats_interval requires stats_file");
    /* Opt-in UDP source-port reuse. Default off keeps M4 per-query new ports.
     * Applied only after the rest of the config succeeds so a failed load cannot
     * leave a previous process-wide setting from a partial parse. */
    uint32_t reuse, max_uses, ttl_ms, pool;
    if (config_number(c, UDP_SPORT_REUSE, 0, 0, 1, false, &reuse, path, err) ||
        config_number(c, UDP_SPORT_REUSE_MAX_USES, 16, 1, 256, false, &max_uses, path, err) ||
        config_number(c, UDP_SPORT_REUSE_TTL_MS, 2000, 100, 60000, false, &ttl_ms, path, err) ||
        config_number(c, UDP_SPORT_REUSE_POOL, 2, 1, 4, false, &pool, path, err)) return -1;
    md_udp_sport_reuse sport = { reuse, max_uses, ttl_ms, pool };
    md_forward_set_udp_sport_reuse(&sport);
    return 0;
}

static void mask_key(uint8_t out[16], const uint8_t *src, unsigned bytes, unsigned mask) {
    memset(out, 0, 16);
    memcpy(out, src, bytes);
    unsigned bits = mask;
    for (unsigned i = 0; i < bytes; i++) {
        if (bits >= 8) bits -= 8;
        else { out[i] &= bits ? (uint8_t)(0xffu << (8 - bits)) : 0; bits = 0; }
    }
}
static int nft_owner_write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}
static int nft_owner_open_append_locked(md_engine *e) {
    if (!e->nft_owner_file) return -1;
    if (e->nft_owner_fd >= 0) return e->nft_owner_fd;
    int fd = open(e->nft_owner_file, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); return -1; }
    e->nft_owner_fd = fd;
    return fd;
}
static void nft_owner_rewrite_locked(md_engine *e) {
    if (!e->nft_owner_file || !e->nft_owners) return;
    struct stat st;
    if (!lstat(e->nft_owner_file, &st)) {
        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "nft owner: refusing non-regular path %s\n", e->nft_owner_file);
            return;
        }
    } else if (errno != ENOENT) return;
    char tmp[1100];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", e->nft_owner_file);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return;
    int fd = mkstemp(tmp);
    if (fd < 0) return;
    int flags = fcntl(fd, F_GETFD);
    bool ok = flags >= 0 && !fcntl(fd, F_SETFD, flags | FD_CLOEXEC) && !fchmod(fd, 0600);
    if (ok) {
        const char hdr[] = "# diversion-dns nft-owners v1\n";
        ok = !nft_owner_write_all(fd, hdr, sizeof(hdr) - 1);
    }
    for (size_t i = 0; ok && i < NFT_OWNER_CAP; i++) {
        const nft_owner_entry *ent = &e->nft_owners[i];
        if (!ent->used || !ent->group_mask || ent->target_id >= e->nft_target_count) continue;
        const nft_target_slot *s = &e->nft_targets[ent->target_id];
        char ip[INET6_ADDRSTRLEN];
        if (!inet_ntop(s->ipv6 ? AF_INET6 : AF_INET, ent->key, ip, sizeof(ip))) continue;
        for (size_t g = 0; ok && g < e->group_count; g++) {
            if (!(ent->group_mask & (uint8_t)(1u << g))) continue;
            char line[384];
            int ln = snprintf(line, sizeof(line), "+ %s %s %s %s %s\n",
                              e->groups[g].name, s->family, s->table, s->set, ip);
            if (ln > 0 && (size_t)ln < sizeof(line))
                ok = !nft_owner_write_all(fd, line, (size_t)ln);
        }
    }
    if (ok && fsync(fd)) ok = false;
    if (close(fd)) ok = false;
    if (ok) {
        if (e->nft_owner_fd >= 0) { close(e->nft_owner_fd); e->nft_owner_fd = -1; }
        if (rename(tmp, e->nft_owner_file)) {
            (void)unlink(tmp);
        } else {
            e->nft_owner_journal_lines = 0;
            (void)nft_owner_open_append_locked(e);
        }
    } else {
        (void)unlink(tmp);
    }
}
static void nft_owner_persist_locked(md_engine *e, unsigned tid, const uint8_t masked[16], unsigned group) {
    if (!e->nft_owner_file || tid >= e->nft_target_count || group >= e->group_count) return;
    const nft_target_slot *s = &e->nft_targets[tid];
    char ip[INET6_ADDRSTRLEN], line[384];
    if (!inet_ntop(s->ipv6 ? AF_INET6 : AF_INET, masked, ip, sizeof(ip))) return;
    int ln = snprintf(line, sizeof(line), "+ %s %s %s %s %s\n",
                      e->groups[group].name, s->family, s->table, s->set, ip);
    if (ln <= 0 || (size_t)ln >= sizeof(line)) return;
    int fd = nft_owner_open_append_locked(e);
    if (fd >= 0 && !nft_owner_write_all(fd, line, (size_t)ln)) {
        if (++e->nft_owner_journal_lines >= NFT_OWNER_CAP * 2u)
            nft_owner_rewrite_locked(e);
    } else {
        if (e->nft_owner_fd >= 0) { close(e->nft_owner_fd); e->nft_owner_fd = -1; }
        nft_owner_rewrite_locked(e);
    }
}
static void nft_owner_insert_locked(md_engine *e, unsigned tid, const uint8_t masked[16],
                                    unsigned bytes, unsigned group, bool persist) {
    uint8_t bit = (uint8_t)(1u << group);
    size_t free_idx = NFT_OWNER_CAP, oldest_idx = 0;
    uint32_t oldest_touch = UINT32_MAX;
    for (size_t i = 0; i < NFT_OWNER_CAP; i++) {
        nft_owner_entry *ent = &e->nft_owners[i];
        if (!ent->used) {
            if (free_idx == NFT_OWNER_CAP) free_idx = i;
            continue;
        }
        if (ent->target_id == (uint8_t)tid && ent->key_bytes == (uint8_t)bytes &&
            !memcmp(ent->key, masked, bytes)) {
            bool added = !(ent->group_mask & bit);
            ent->group_mask |= bit;
            ent->touch = ++e->nft_owner_touch;
            if (persist && added) nft_owner_persist_locked(e, tid, masked, group);
            return;
        }
        if (ent->touch <= oldest_touch) { oldest_touch = ent->touch; oldest_idx = i; }
    }
    size_t slot = free_idx < NFT_OWNER_CAP ? free_idx : oldest_idx;
    nft_owner_entry *ent = &e->nft_owners[slot];
    memcpy(ent->key, masked, 16);
    ent->target_id = (uint8_t)tid;
    ent->group_mask = bit;
    ent->key_bytes = (uint8_t)bytes;
    ent->used = 1;
    ent->touch = ++e->nft_owner_touch;
    if (persist) nft_owner_persist_locked(e, tid, masked, group);
}
static void nft_owner_replay_line_locked(md_engine *e, char *line) {
    if (line[0] != '+' || line[1] != ' ') return;
    char gname[GROUP_NAME_MAX + 1], family[8], table[128], set[128], ip[INET6_ADDRSTRLEN], extra;
    if (sscanf(line + 2, "%16s %7s %127s %127s %45s %c", gname, family, table, set, ip, &extra) != 5) return;
    unsigned g;
    for (g = 0; g < e->group_count; g++) if (!strcmp(e->groups[g].name, gname)) break;
    if (g == e->group_count) return;
    unsigned tid;
    for (tid = 0; tid < e->nft_target_count; tid++) {
        const nft_target_slot *s = &e->nft_targets[tid];
        if (!strcmp(s->family, family) && !strcmp(s->table, table) && !strcmp(s->set, set)) break;
    }
    if (tid == e->nft_target_count) return;
    const nft_target_slot *s = &e->nft_targets[tid];
    uint8_t raw[16] = {0}, masked[16];
    if (inet_pton(s->ipv6 ? AF_INET6 : AF_INET, ip, raw) != 1) return;
    unsigned bytes = s->ipv6 ? 16u : 4u;
    mask_key(masked, raw, bytes, s->mask);
    nft_owner_insert_locked(e, tid, masked, bytes, g, false);
}
static void nft_owner_load(md_engine *e) {
    if (e->check || !e->nft_owner_file || !e->nft_owners || !e->nft_owner_lock_ok) return;
    int fd = open(e->nft_owner_file, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > NFT_OWNER_FILE_MAX) {
            close(fd);
            fprintf(stderr, "nft owner: refusing non-regular or oversized file %s\n", e->nft_owner_file);
        } else {
            FILE *f = fdopen(fd, "rb");
            if (f) {
                char line[400], chunk[4096];
                size_t used = 0, bytes = 0, rows = 0;
                bool invalid = false;
                pthread_mutex_lock(&e->nft_owner_lock);
                while (rows < NFT_OWNER_ROWS_MAX && bytes < NFT_OWNER_FILE_MAX) {
                    size_t want = NFT_OWNER_FILE_MAX - bytes;
                    if (want > sizeof(chunk)) want = sizeof(chunk);
                    size_t n = fread(chunk, 1, want, f);
                    bytes += n;
                    for (size_t i = 0; i < n && rows < NFT_OWNER_ROWS_MAX; i++) {
                        if (chunk[i] == '\n') {
                            rows++; line[used] = 0;
                            if (!invalid && used) nft_owner_replay_line_locked(e, line);
                            used = 0; invalid = false;
                        } else if (!chunk[i] || used == sizeof(line) - 1) invalid = true;
                        else if (!invalid) line[used++] = chunk[i];
                    }
                    if (n < want) break;
                }
                if (rows < NFT_OWNER_ROWS_MAX && feof(f) && used && !invalid) {
                    line[used] = 0;
                    nft_owner_replay_line_locked(e, line);
                }
                nft_owner_rewrite_locked(e);
                pthread_mutex_unlock(&e->nft_owner_lock);
                fclose(f);
            } else close(fd);
        }
    }
}
typedef struct { md_engine *e; unsigned group; const int *tids; } nft_owner_ctx;
static int nft_owner_rr(const md_packet *p, const md_rr *rr, void *arg) {
    nft_owner_ctx *ctx = arg;
    if (rr->section || rr->class_ != 1 || (rr->type != 1 && rr->type != 28)) return 0;
    unsigned v6 = rr->type == 28 ? 1u : 0u;
    int tid = ctx->tids[v6];
    unsigned bytes = v6 ? 16u : 4u;
    if (tid < 0 || rr->data_len != bytes) return 0;
    md_engine *e = ctx->e;
    uint8_t masked[16];
    mask_key(masked, p->data + rr->data_offset, bytes, e->nft_targets[tid].mask);
    nft_owner_insert_locked(e, (unsigned)tid, masked, bytes, ctx->group, true);
    return 0;
}
static void nft_owner_record(md_engine *e, unsigned group, bool is_tunnel,
                             const md_packet *response, const md_dns_view *view) {
    if (!e->nft_owners || !e->nft_owner_lock_ok || !response->len || !view->addresses || group >= MD_MAX_GROUPS) return;
    const int *tids = is_tunnel ? e->tunnel_nft_target_id : e->groups[group].nft_target_id;
    if (tids[0] < 0 && tids[1] < 0) return;
    char scratch[MD_ERROR_SIZE];
    nft_owner_ctx ctx = { e, group, tids };
    pthread_mutex_lock(&e->nft_owner_lock);
    (void)md_dns_view_each(response, view, nft_owner_rr, &ctx, scratch);
    pthread_mutex_unlock(&e->nft_owner_lock);
}
static void nft_owner_release_groups(md_engine *e, uint8_t flush_mask) {
    if (!e->nft_owners || !e->nft_owner_lock_ok || !e->nft_target_count || !flush_mask) return;
    uint8_t (*del_keys[NFT_TARGET_SLOTS])[16] = {0};
    size_t del_count[NFT_TARGET_SLOTS] = {0};
    size_t del_cap[NFT_TARGET_SLOTS] = {0};
    bool affected[NFT_TARGET_SLOTS] = {0};
    bool any_removed = false;
    pthread_mutex_lock(&e->nft_owner_lock);
    for (size_t i = 0; i < NFT_OWNER_CAP; i++) {
        nft_owner_entry *ent = &e->nft_owners[i];
        if (!ent->used || !(ent->group_mask & flush_mask)) continue;
        ent->group_mask &= (uint8_t)~flush_mask;
        any_removed = true;
        if (ent->group_mask) continue;
        unsigned tid = ent->target_id;
        ent->used = 0;
        if (tid >= e->nft_target_count) continue;
        affected[tid] = true;
        if (del_count[tid] == del_cap[tid]) {
            size_t ncap = del_cap[tid] ? del_cap[tid] * 2u : 16u;
            uint8_t (*grown)[16] = realloc(del_keys[tid], ncap * sizeof(*grown));
            if (!grown) continue;
            del_keys[tid] = grown;
            del_cap[tid] = ncap;
        }
        memcpy(del_keys[tid][del_count[tid]++], ent->key, 16);
    }
    if (any_removed && e->nft_owner_file) nft_owner_rewrite_locked(e);
    pthread_mutex_unlock(&e->nft_owner_lock);
    for (size_t tid = 0; tid < e->nft_target_count; tid++) {
        if (!affected[tid]) { free(del_keys[tid]); continue; }
        nft_target_slot *s = &e->nft_targets[tid];
        if (del_count[tid] && s->sample) {
            char derr[MD_ERROR_SIZE] = {0};
            if (md_nft_delete_keys(s->sample, s->ipv6, (const uint8_t (*)[16])del_keys[tid], del_count[tid], derr))
                fprintf(stderr, "nftset warning: targeted flush delete %s/%s/%s failed: %s\n",
                        s->family, s->table, s->set, derr);
        }
        free(del_keys[tid]);
        for (size_t g = 0; g < e->group_count; g++) {
            int *ids = e->groups[g].nft_target_id;
            if (e->groups[g].nft && (ids[0] == (int)tid || ids[1] == (int)tid))
                md_nft_invalidate_cache(e->groups[g].nft);
        }
        if (e->tunnel_nft && (e->tunnel_nft_target_id[0] == (int)tid || e->tunnel_nft_target_id[1] == (int)tid))
            md_nft_invalidate_cache(e->tunnel_nft);
    }
}
/* view 是 response 当前内容的整包校验结果（上游接收或缓存命中时各解析一次）；
 * TTL 规范化只原地改 TTL，view 仍然有效，随后 nft 与缓存写入共用它。
 * commit_lock 读锁保证 flush 确认返回后，旧代次响应既不写缓存也不写 nft。 */
static int finalize(md_engine *e, unsigned group, md_packet *response, md_dns_view *view, md_dns_query *qv, uint64_t deadline, char *err) {
    if (md_now() >= deadline) { qv->stats_error = MD_SE_DEADLINE; return fail(err, "query execution deadline exceeded"); }
    if (response->len && md_dns_normalize_ttl_view_cap(response, view, e->groups[group].max_ttl, err)) { qv->stats_error = MD_SE_RESPONSE; return -1; }
    if (response->len) qv->stats_rcode = md_dns_view_rcode(response, view);
    md_trace_mark(MD_T_NFT0);
    bool is_tunnel = qv->route == 2;
    md_nft *target = is_tunnel ? e->tunnel_nft : e->groups[group].nft;
    int rc = 0;
    if (target && response->len) {
        if (e->groups[group].commit_lock_ok) pthread_rwlock_rdlock(&e->groups[group].commit_lock);
        uint32_t cur = md_engine_group_epoch(e, group);
        if (!qv->cache_epoch || qv->cache_epoch == cur) {
            rc = md_nft_apply_view(target, response, view, err);
            if (!rc) nft_owner_record(e, group, is_tunnel, response, view);
        }
        if (e->groups[group].commit_lock_ok) pthread_rwlock_unlock(&e->groups[group].commit_lock);
    }
    if (rc) qv->stats_error = MD_SE_NFT;
    md_trace_mark(MD_T_NFT1);
    if (!rc && md_now() >= deadline) { qv->stats_error = MD_SE_DEADLINE; rc = fail(err, "query execution deadline exceeded"); }
    return rc;
}
/* A forwarding error never crosses between routing groups. Store otherwise
 * valid answers even if nft finalization fails, as before. */
/* 按域名覆盖 stale 秒数（首个匹配生效）；-1 使用组默认值。只在写入缓存时匹配。 */
static unsigned route_group(md_engine *e, size_t entry, md_dns_query *qv);
static int64_t stale_for(const md_engine *e, const md_dns_query *qv) {
    for (size_t i = 0; i < e->override_count; i++)
        if (md_domain_match(e->overrides[i].domains, qv->q.name)) return e->overrides[i].seconds;
    return -1;
}
static int resolve_ex(md_engine *e, unsigned group, const md_packet *query, md_dns_query *qv, md_packet *response, uint64_t deadline, bool refresh, char *err);
static int resolve(md_engine *e, unsigned group, const md_packet *query, md_dns_query *qv, md_packet *response, uint64_t deadline, char *err) {
    return resolve_ex(e, group, query, qv, response, deadline, false, err);
}
/* refresh=true：后台刷新/prefetch/预热。需要 nft 的组同样经 finalize 写 nft，
 * 使新地址在客户端使用前进入集合；SERVFAIL 不会覆盖仍有效的正向旧答案。 */
static uint64_t group_deadline_sec(const md_engine *e, unsigned group) {
    uint32_t ms = e->groups[group].upstream_timeout_ms;
    return ms <= 5000u ? 5u : (uint64_t)((ms + 999u) / 1000u + 1u);
}
static int resolve_ex(md_engine *e, unsigned group, const md_packet *query, md_dns_query *qv, md_packet *response, uint64_t deadline, bool refresh, char *err) {
    if (md_now() >= deadline) { qv->stats_error = MD_SE_DEADLINE; return fail(err, "query execution deadline exceeded"); }
    upstream_group *ug = &e->groups[group].upstream;
    md_dns_view *view = md_dns_view_scratch();
    if (!view) { qv->stats_error = MD_SE_MEMORY; return fail(err, "out of memory for DNS view"); }
    md_trace_mark(MD_T_UP_SEND);
    int rc = md_forward_q(ug->items, ug->count, ug->concurrent, query, qv, response, view, err);
    if (rc) qv->stats_error = strstr(err, "upstream query timed out") ? MD_SE_UPSTREAM_TIMEOUT : MD_SE_UPSTREAM;
    md_trace_mark(MD_T_UP_RECV);
    /* md_forward_view 只交出已校验的响应；防御性地在 view 缺失时重新解析。 */
    if (response->len && (!view->valid || view->len != response->len) && md_dns_view_parse(response, view, err)) {
        qv->stats_error = MD_SE_RESPONSE; response->len = 0; return -1;
    }
    bool ttl_ok = true;
    if (response->len && md_dns_normalize_ttl_view_cap(response, view, e->groups[group].max_ttl, err)) {
        qv->stats_error = MD_SE_RESPONSE;
        ttl_ok = false;
        if (!rc) rc = -1;
    }
    if (response->len && ttl_ok) qv->stats_rcode = md_dns_view_rcode(response, view);
    if (!rc && md_now() >= deadline) {
        qv->stats_error = MD_SE_DEADLINE;
        rc = fail(err, "query execution deadline exceeded");
    }
    md_trace_mark(MD_T_NFT0);
    bool is_tunnel = qv->route == 2;
    md_nft *target = is_tunnel ? e->tunnel_nft : e->groups[group].nft;
    if (e->groups[group].commit_lock_ok) pthread_rwlock_rdlock(&e->groups[group].commit_lock);
    uint32_t cur = md_engine_group_epoch(e, group);
    bool epoch_ok = !qv->cache_epoch || qv->cache_epoch == cur;
    if (epoch_ok) {
        if (!rc && target && response->len) {
            rc = md_nft_apply_view(target, response, view, err);
            if (!rc) nft_owner_record(e, group, is_tunnel, response, view);
            else qv->stats_error = MD_SE_NFT;
        }
        if (ttl_ok && response->len && e->cache && e->groups[group].cache_enabled) {
            md_cache_put_opts po = { group, e->override_count ? stale_for(e, qv) : -1, refresh, qv->cache_epoch ? qv->cache_epoch : cur };
            (void)md_cache_put_ex(e->cache, query, qv, response, view, md_now(), &po);
        }
    }
    if (e->groups[group].commit_lock_ok) pthread_rwlock_unlock(&e->groups[group].commit_lock);
    md_trace_mark(MD_T_NFT1);
    if (!rc && md_now() >= deadline) { qv->stats_error = MD_SE_DEADLINE; rc = fail(err, "query execution deadline exceeded"); }
    return rc;
}
static void *refresh_thread(void *opaque) {
    refresh_job *job = opaque;
    md_packet *response = calloc(1, sizeof(*response)); char err[MD_ERROR_SIZE] = {0};
    md_trace tr; memset(&tr, 0, sizeof(tr));
    if (md_trace_enabled) { tr.flags = MD_TF_REFRESH_JOB; tr.t[MD_T_ENGINE0] = md_now_ns(); md_trace_cur = &tr; }
    int rc = -1;
    bool accepted = false, ok = false;
    if (response) {
        rc = resolve_ex(job->engine, job->group, &job->query, &job->qv, response, md_now() + group_deadline_sec(job->engine, job->group), true, err);
        md_dns_view *view = md_dns_view_scratch();
        if (response->len >= 12 && view && view->valid && view->len == response->len) {
            unsigned rcode = md_dns_view_rcode(response, view);
            accepted = (rcode == 0 || rcode == 3) && !view->signed_ &&
                !(md_read16(response->data + 2) & 0x0200) &&
                md_dns_view_matches(&job->query, &job->qv.q, response, view);
        }
        /* A valid uncacheable replacement (e.g. TTL=0) still revokes old data.
         * Finalization failures are not successful refreshes, even when the
         * existing policy stores the new DNS answer for a later nft retry. */
        ok = !rc && accepted;
        free(response);
    }
    if (md_trace_enabled) {
        md_trace_cur = NULL; tr.t[MD_T_ENGINE1] = md_now_ns();
        if (rc) tr.flags |= MD_TF_ERROR;
        md_trace_emit(&tr, &job->query);
    }
    md_cache_refresh_finish(job->engine->cache, &job->query, &job->qv, md_now(), accepted);
    /* Count completed jobs after releasing the in-flight marker. Failed keys
     * retain a retry deadline, so completion does not imply immediate retry. */
    md_cache_count(job->engine->cache, job->group, ok ? MD_CS_REFRESH_OK : MD_CS_REFRESH_FAIL);
    pthread_mutex_lock(&job->engine->lock); job->done = true; pthread_mutex_unlock(&job->engine->lock);
    return NULL;
}
/* stale 刷新与 prefetch 共用去重占位（同一 key 只有一个在途刷新）；
 * 总线程上限 64，prefetch 另受 cache_prefetch_max 限制。 */
static void refresh_start(md_engine *e, unsigned group, const md_packet *query, const md_dns_query *qv, bool prefetch) {
    pthread_mutex_lock(&e->lock);
    refresh_job **link = &e->jobs; size_t active = 0, prefetching = 0;
    while (*link) {
        refresh_job *job = *link;
        if (job->done) { *link = job->next; pthread_join(job->thread, NULL); free(job); }
        else { active++; prefetching += job->prefetch; link = &job->next; }
    }
    uint64_t now_ns = md_now_ns();
    if (!e->refresh_refill_ns) {
        e->refresh_refill_ns = now_ns;
        e->refresh_tokens = REFRESH_BURST;
    } else if (now_ns >= e->refresh_refill_ns) {
        uint64_t elapsed = now_ns - e->refresh_refill_ns;
        uint64_t add = elapsed / REFRESH_TOKEN_NS;
        if (add) {
            e->refresh_tokens = add >= REFRESH_BURST - e->refresh_tokens ?
                REFRESH_BURST : e->refresh_tokens + (unsigned)add;
            e->refresh_refill_ns = now_ns - elapsed % REFRESH_TOKEN_NS;
        }
    }
    if (e->stopping || active >= 64 || !e->refresh_tokens || (prefetch && prefetching >= e->prefetch_max) ||
        !md_cache_refresh_begin_at(e->cache, query, qv, md_now())) {
        if (prefetch) md_cache_prefetch_cancel(e->cache, query, qv);
        pthread_mutex_unlock(&e->lock); return;
    }
    --e->refresh_tokens;
    refresh_job *job = calloc(1, sizeof(*job));
    if (!job) {
        md_cache_refresh_finish(e->cache, query, qv, md_now(), false);
        md_cache_count(e->cache, group, MD_CS_REFRESH_FAIL);
        pthread_mutex_unlock(&e->lock); return;
    }
    job->engine = e; job->query = *query; job->qv = *qv; job->group = group; job->prefetch = prefetch; job->next = e->jobs;
    if (md_thread_create(&job->thread, refresh_thread, job)) {
        md_cache_refresh_finish(e->cache, query, qv, md_now(), false);
        md_cache_count(e->cache, group, MD_CS_REFRESH_FAIL);
        free(job);
    }
    else {
        e->jobs = job; md_trace_flag(MD_TF_REFRESH_START);
        if (prefetch) md_cache_count(e->cache, group, MD_CS_PREFETCH);
    }
    pthread_mutex_unlock(&e->lock);
}
/* ---- restart warm-up (names only, never addresses) ---- */
static void print_cache_stats(md_engine *e) {
    md_cache_stats st; md_cache_get_stats(e->cache, &st);
    for (size_t g = 0; g < e->group_count; ++g) {
        char line[1024]; int used = snprintf(line, sizeof(line), "cache stats %s: entries=%zu bytes=%llu epoch=%u",
            e->groups[g].name, st.entries[g], (unsigned long long)st.bytes[g], st.epoch[g]);
        for (unsigned i = 0; i < MD_CS_COUNT && used > 0 && (size_t)used < sizeof(line); ++i)
            used += snprintf(line + used, sizeof(line) - (size_t)used, " %s=%llu", md_cache_stat_names[i], (unsigned long long)st.v[g][i]);
        fprintf(stderr, "%s\n", line);
    }
}
/* Atomic replacement; never open an existing temporary path for writing. */
static int warm_save(md_engine *e) {
    if (!e->warm_file || !e->cache) return 0;
    struct stat st;
    if (!lstat(e->warm_file, &st)) {
        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "cache warm: refusing non-regular save path %s\n", e->warm_file); return -1;
        }
    } else if (errno != ENOENT) {
        fprintf(stderr, "cache warm: cannot inspect %s: %s\n", e->warm_file, strerror(errno)); return -1;
    }
    size_t size = (size_t)e->warm_max * 272 + 64; char *buf = malloc(size);
    if (!buf) return -1;
    int head = snprintf(buf, size, "# diversion-dns cache warm v1 (names only)\n");
    size_t lines = md_cache_hot_names(e->cache, buf + head, size - (size_t)head, e->warm_max); (void)lines;
    size_t len = strlen(buf);
    char tmp[1100]; snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", e->warm_file);
    int fd = mkstemp(tmp), rc = -1;
    if (fd >= 0) {
        int flags = fcntl(fd, F_GETFD);
        if (flags >= 0 && !fcntl(fd, F_SETFD, flags | FD_CLOEXEC) && !fchmod(fd, 0600)) {
            size_t off = 0;
            while (off < len) {
                ssize_t n = write(fd, buf + off, len - off);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) { if (!n) errno = EIO; break; }
                off += (size_t)n;
            }
            if (off == len && !fsync(fd)) rc = 0;
        }
        int saved = errno;
        if (close(fd) && !rc) { saved = errno; rc = -1; }
        if (!rc && rename(tmp, e->warm_file)) { saved = errno; rc = -1; }
        /* Only this successful mkstemp created tmp; failures elsewhere own no path. */
        if (rc) { (void)unlink(tmp); errno = saved; }
    }
    if (rc) fprintf(stderr, "cache warm: cannot save %s: %s\n", e->warm_file, strerror(errno));
    free(buf); return rc;
}
static bool warm_label_char(unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '*';
}
/* "<keyflags> <qtype> <name>" -> 与原客户端同一缓存 key 的查询（AD/CD/DO 位还原）。 */
static int warm_query(const char *line, md_packet *q) {
    unsigned flags, type; char name[256], extra;
    if (sscanf(line, "%u %u %255s %c", &flags, &type, name, &extra) != 3 || flags > 7 || (type != 1 && type != 28)) return -1;
    memset(q, 0, sizeof(*q));
    md_write16(q->data, (uint16_t)(rand() & 0xffff));
    md_write16(q->data + 2, (uint16_t)(0x0100 | ((flags & 1) ? 0x20 : 0) | ((flags & 2) ? 0x10 : 0)));
    md_write16(q->data + 4, 1); size_t len = 12, label = 0;
    for (const char *p = name;; ++p) {
        if (*p == '.' || !*p) {
            size_t n = (size_t)(p - name) - label;
            if (!n || n > 63) return -1;
            q->data[len++] = (uint8_t)n; memcpy(q->data + len, name + label, n); len += n; label = (size_t)(p - name) + 1;
            if (!*p) break;
        } else if (!warm_label_char((unsigned char)*p)) return -1;
        if (len > 250) return -1;
    }
    q->data[len++] = 0; md_write16(q->data + len, (uint16_t)type); md_write16(q->data + len + 2, 1); len += 4;
    if (flags & 4) {
        const uint8_t opt[] = {0,0,41,4,208,0,0,0x80,0,0,0};
        memcpy(q->data + len, opt, sizeof(opt)); len += sizeof(opt); md_write16(q->data + 10, 1);
    }
    q->len = len; return 0;
}
#include "cache_keep.h"
/* 可被 stopping 打断的实时等待；返回 true 表示应退出。 */
static bool maintenance_wait(md_engine *e, uint64_t ms) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(ms / 1000); ts.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&e->lock);
    while (!e->stopping && pthread_cond_timedwait(&e->wake, &e->lock, &ts) != ETIMEDOUT) {}
    bool stop = e->stopping; pthread_mutex_unlock(&e->lock); return stop;
}
static bool warm_stopping(md_engine *e) {
    pthread_mutex_lock(&e->lock); bool stop = e->stopping; pthread_mutex_unlock(&e->lock); return stop;
}
/* Returns true only when shutdown interrupts pacing. */
static bool warm_line(md_engine *e, const char *line, md_packet *q, md_packet *r,
                      md_packet *probe, uint32_t *done, uint64_t pace) {
    if (line[0] == '#' || warm_query(line, q)) return false;
    md_dns_query qv; char err[MD_ERROR_SIZE];
    if (md_dns_query_parse(q, &qv, err)) return false;
    unsigned group = route_group(e, 0, &qv);
    if (!e->groups[group].cache_enabled) return false;
    if (e->groups[group].filter_aaaa && qv.q.type == 28 && qv.q.class_ == 1) return false;
    if (md_cache_get_ex(e->cache, q, &qv, probe, NULL, md_now(), group, 0, NULL) == 1) return false;
    if (maintenance_wait(e, pace)) return true;
    r->len = 0; ++*done;
    (void)resolve_ex(e, group, q, &qv, r, md_now() + group_deadline_sec(e, group), true, err);
    md_cache_count(e->cache, group, MD_CS_WARM);
    return false;
}
/* Sequential, paced startup queries use normal resolution (CN goes through nft).
 * Nonblocking open rejects FIFOs without waiting; no symlink or device is read.
 * Byte/row bounds also cover comments and invalid lines, including growing files. */
static void warm_load(md_engine *e) {
    int fd = open(e->warm_file, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > WARM_FILE_MAX) {
        close(fd); fprintf(stderr, "cache warm: refusing non-regular or oversized file %s\n", e->warm_file); return;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) { close(fd); return; }
    md_packet *q = malloc(sizeof(*q)), *r = malloc(sizeof(*r)), *probe = malloc(sizeof(*probe));
    char line[400], chunk[4096]; size_t used = 0, bytes = 0;
    uint32_t done = 0, rows = 0; uint64_t pace = 1000 / e->warm_qps;
    bool invalid = false, stop = false;
    while (q && r && probe && done < e->warm_max && rows < WARM_ROWS_MAX && bytes < WARM_FILE_MAX) {
        if (warm_stopping(e)) { stop = true; break; }
        size_t want = WARM_FILE_MAX - bytes;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        size_t n = fread(chunk, 1, want, f); bytes += n;
        for (size_t i = 0; i < n && done < e->warm_max && rows < WARM_ROWS_MAX; ++i) {
            if (chunk[i] == '\n') {
                ++rows; line[used] = 0;
                if (!invalid && warm_line(e, line, q, r, probe, &done, pace)) { stop = true; break; }
                used = 0; invalid = false;
            } else if (!chunk[i] || used == sizeof(line) - 1) invalid = true;
            else if (!invalid) line[used++] = chunk[i];
        }
        if (stop || n < want) break;
    }
    /* An overlong/NUL-containing row is discarded through its newline, so its
     * suffix can never become a separate query. A final short row is accepted. */
    if (q && r && probe && !stop && !warm_stopping(e) && done < e->warm_max &&
        rows < WARM_ROWS_MAX && feof(f) && used && !invalid) {
        line[used] = 0; (void)warm_line(e, line, q, r, probe, &done, pace);
    }
    free(q); free(r); free(probe); fclose(f);
    fprintf(stderr, "cache warm: prewarmed %u names from %s\n", (unsigned)done, e->warm_file);
}
static void *maintenance_thread(void *opaque) {
    md_engine *e = opaque;
    if (e->warm_file) warm_load(e);
    /* The fixed-list scheduler has one sequential upstream operation at most.
     * It never occupies foreground worker queues. Wakeups/clock reads exist
     * only in this opt-in maintenance thread, never on the query hot path. */
    md_packet *q = e->keep_count ? malloc(sizeof(*q)) : NULL;
    md_packet *r = e->keep_count ? malloc(sizeof(*r)) : NULL;
    if (e->keep_count && (!q || !r)) fprintf(stderr, "cache keep: cannot allocate packets\n");
    uint64_t saved = md_now(), printed = saved;
    while (!maintenance_wait(e, e->keep_count ? 100 : 1000)) {
        if (q && r) keep_tick(e, q, r);
        uint64_t now = md_now();
        if (e->warm_file && now - saved >= e->warm_save) { saved = now; (void)warm_save(e); }
        if (e->stats_interval && now - printed >= e->stats_interval) { printed = now; print_cache_stats(e); }
    }
    free(q); free(r);
    return NULL;
}
md_engine *md_engine_load(const char *path, bool check, char *err) {
    char scratch_error[MD_ERROR_SIZE] = {0};
    if (!err) err = scratch_error;
    if (!path) { fail(err, "<config>:1: configuration path is required"); return NULL; }
    md_engine *e = calloc(1, sizeof(*e));
    if (!e) { config_error(err, path, 1, "out of memory"); return NULL; }
    e->check = check;
    e->nft_owner_fd = -1;
    if (pthread_mutex_init(&e->lock, NULL)) { free(e); config_error(err, path, 1, "cannot initialize engine mutex"); return NULL; }
    config *c = calloc(1, sizeof(*c));
    if (!c) { md_engine_free(e); config_error(err, path, 1, "out of memory"); return NULL; }
    int rc = config_read(c, path, err);
    if (!rc) rc = build_config(e, c, path, err);
    config_free(c);
    free(c);
    if (!rc && !pthread_cond_init(&e->wake, NULL)) e->wake_ok = true;
    else if (!rc) rc = config_error(err, path, 1, "cannot initialize engine condition");
    if (!rc && !check && e->cache) {
        const char *env = getenv("DIVERSION_CACHE_STATS");
        unsigned long n = env ? strtoul(env, NULL, 10) : 0;
        e->stats_interval = n >= 5 && n <= 86400 ? (uint32_t)n : 0;
    }
    if (rc) { md_engine_free(e); return NULL; }
    return e;
}
/* The server calls this only after every listener and worker is ready. A bad
 * config or failed bind therefore neither prewarms nor replaces an old file. */
int md_engine_start(md_engine *e, char *err) {
    if (!e || e->check || !e->wake_ok || e->stopping) return fail(err, "engine is not ready to start");
    if (e->runtime_started) return 0;
    nft_owner_load(e);
    if (md_stats_start(e->stats, err)) return -1;
    if (e->cache && (e->warm_file || e->stats_interval || e->keep_count)) {
        int rc = md_thread_create(&e->maintenance, maintenance_thread, e);
        if (rc) return fail(err, "cache maintenance thread: %s", strerror(rc));
        e->maintenance_running = true;
    }
    e->runtime_started = true;
    return 0;
}
md_stats *md_engine_stats(md_engine *e) { return e ? e->stats : NULL; }
size_t md_engine_listener_count(const md_engine *e) { return e ? e->listener_count : 0; }
const md_listener *md_engine_listener(const md_engine *e, size_t i) { return e && i < e->listener_count ? &e->listeners[i] : NULL; }
size_t md_engine_group_count(const md_engine *e) { return e ? e->group_count : 0; }
const char *md_engine_group_name(const md_engine *e, size_t group) { return e && group < e->group_count ? e->groups[group].name : NULL; }
unsigned md_engine_group_workers(const md_engine *e, size_t group) { return e && group < e->group_count ? e->groups[group].workers : 0; }
const char *md_engine_control_socket(const md_engine *e) { return e ? e->control_socket : NULL; }
uint32_t md_engine_group_epoch(md_engine *e, size_t group) {
    if (!e || group >= e->group_count) return 0;
    return atomic_load_explicit(&e->group_epoch[group], memory_order_acquire);
}
static uint32_t bump_group_epoch(md_engine *e, size_t g) {
    uint32_t ep = e->cache ? md_cache_bump_epoch(e->cache, (unsigned)g) : 0;
    if (!ep) {
        uint32_t prev = atomic_load_explicit(&e->group_epoch[g], memory_order_relaxed);
        do { ep = prev + 1u; if (!ep) ep = 1u; }
        while (!atomic_compare_exchange_weak_explicit(&e->group_epoch[g], &prev, ep,
                                                      memory_order_release, memory_order_relaxed));
    } else {
        atomic_store_explicit(&e->group_epoch[g], ep, memory_order_release);
    }
    return ep;
}
int md_engine_flush_cache(md_engine *e, const char *target, char *out, size_t out_size) {
    if (!e || !target || !out || !out_size) return -1;
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", target);
    char *name = trim(buf);
    if (!*name) { snprintf(out, out_size, "err missing group name\n"); return -1; }
    size_t g_start = 0, g_end = 0;
    bool is_batch = false;
    if (!strcmp(name, "all") || !strcmp(name, "all-foreign")) {
        g_start = !strcmp(name, "all") ? 0 : 1;
        g_end = e->group_count;
        is_batch = true;
    } else {
        bool found = false;
        for (size_t g = 0; g < e->group_count; g++) {
            if (!strcmp(e->groups[g].name, name)) {
                g_start = g; g_end = g + 1; found = true; break;
            }
        }
        if (!found) { snprintf(out, out_size, "err unknown group: %s\n", name); return -1; }
    }
    /* Acquire commit write locks in ascending group order after bumping epochs so
     * no stale in-flight response can write cache or nft after flush returns ok. */
    uint8_t flush_mask = 0;
    uint32_t last_ep = 0;
    for (size_t g = g_start; g < g_end; g++) {
        last_ep = bump_group_epoch(e, g);
        flush_mask |= (uint8_t)(1u << g);
    }
    for (size_t g = g_start; g < g_end; g++)
        if (e->groups[g].commit_lock_ok) pthread_rwlock_wrlock(&e->groups[g].commit_lock);
    nft_owner_release_groups(e, flush_mask);
    for (size_t g = g_end; g > g_start; g--)
        if (e->groups[g - 1].commit_lock_ok) pthread_rwlock_unlock(&e->groups[g - 1].commit_lock);
    if (is_batch) snprintf(out, out_size, "ok target=%s flushed=%u\n", name, (unsigned)(g_end - g_start));
    else snprintf(out, out_size, "ok group=%s epoch=%u\n", name, last_ep);
    return 0;
}
int md_control_read_socket_path(const char *config_path, char *out, size_t out_size, char *err) {
    if (!config_path || !out || !out_size) return fail(err, "invalid control socket lookup arguments");
    config *c = calloc(1, sizeof(*c));
    if (!c) return fail(err, "out of memory");
    int rc = config_read(c, config_path, err);
    if (!rc) {
        const char *ctrl = value(c, CONTROL_SOCKET);
        if (!*ctrl) rc = fail(err, "%s: control_socket is not configured", config_path);
        else if (!valid_control_socket(ctrl) || strlen(ctrl) >= out_size) rc = fail(err, "%s: invalid control_socket path", config_path);
        else snprintf(out, out_size, "%s", ctrl);
    }
    config_free(c);
    free(c);
    return rc;
}
const md_server_limits *md_engine_server_limits(const md_engine *e) { return e ? &e->limits : NULL; }
static bool valid_entry(const md_engine *e, size_t entry) {
    return entry == 0 || (entry >= 2 && entry < e->group_count);
}
/* 路由优先级：专属 listener 绑定 -> 自定义专线组 (2..G-1) -> 兼容 tunnel_domain_file ->
 * CN 组 (0) -> 默认海外组 (1)。结果备忘于 qv->route/cache_group/cache_epoch。 */
static unsigned route_group(md_engine *e, size_t entry, md_dns_query *qv) {
    if (qv->route < 0) {
        unsigned g;
        if (entry >= 2 && entry < e->group_count) {
            g = (unsigned)entry;
            qv->route = (signed char)(g + 1);
        } else {
            g = 1;
            bool matched = false;
            for (size_t i = 2; i < e->group_count; i++) {
                if (e->groups[i].domains && md_domain_match(e->groups[i].domains, qv->q.name)) {
                    g = (unsigned)i; qv->route = (signed char)(g + 1); matched = true; break;
                }
            }
            if (!matched) {
                if (e->tunnel && md_domain_match(e->tunnel, qv->q.name)) { g = 1; qv->route = 2; }
                else if (md_domain_match(e->groups[0].domains, qv->q.name)) { g = 0; qv->route = 1; }
                else { g = 1; qv->route = 0; }
            }
        }
        qv->cache_group = (unsigned char)g;
        qv->cache_epoch = e->cache ? md_cache_epoch(e->cache, g) : e->group_epoch[g];
    }
    return qv->cache_group;
}
static bool filter_aaaa_reply(const md_engine *e, unsigned group, const md_packet *q, md_dns_query *qv, md_packet *r) {
    if (!e->groups[group].filter_aaaa || qv->q.class_ != 1 ||
        (qv->q.type != 28 && qv->q.type != 64 && qv->q.type != 65)) return false;
    if (md_dns_error_q(q, qv, r, 0)) return false;
    qv->stats_rcode = 0; qv->stats_error = 0; qv->stats_cache = 0; qv->aaaa_filtered = true;
    md_trace_flag(MD_TF_HIT_FRESH);
    return true;
}
unsigned md_engine_dispatch(md_engine *e, size_t entry, const md_packet *q, md_packet *r) {
    md_dns_query qv = { .valid = false };
    return md_engine_dispatch_q(e, entry, q, &qv, r);
}
unsigned md_engine_dispatch_q(md_engine *e, size_t entry, const md_packet *q, md_dns_query *qv, md_packet *r) {
    if (r) r->len = 0;
    /* Invalid input fails fast in md_engine_query without upstream I/O. */
    if (!e || !q || !r || !qv || !valid_entry(e, entry) || e->check) return MD_LANE_CACHED;
    char err[MD_ERROR_SIZE];
    if (!md_dns_query_ok(q, qv) && md_dns_query_parse(q, qv, err)) return MD_LANE_CACHED;
    unsigned group = route_group(e, entry, qv);
    if (filter_aaaa_reply(e, group, q, qv, r)) return MD_LANE_REPLY;
    if (!e->groups[group].cache_enabled) {
        qv->stats_cache = 0; qv->cache_memo = 0;
        return 1u + group;
    }
    /* 只有无需写 nft 的新鲜命中在此回复；需要写 nft 的组仅探测状态，
     * 由 worker 的 md_engine_query 解析唯一一次。 */
    bool writes_nft = qv->route == 2 || e->groups[group].nft != NULL;
    md_dns_view *view = writes_nft ? NULL : md_dns_view_scratch();
    if (!writes_nft && !view) return MD_LANE_CACHED;
    /* 每个请求在此计数一次（命中/未命中原因）并认领 prefetch，结果记入
     * qv->cache_memo，worker 不重复计数。需要 prefetch 的新鲜命中转入
     * 缓存 lane，由 worker 启动后台刷新，事件循环不创建线程。 */
    md_cache_hit info;
    int hit = md_cache_get_ex(e->cache, q, qv, r, view, md_now(), group,
                              MD_CACHE_COUNT | MD_CACHE_CLAIM, &info);
    qv->stats_cache = e->cache ? (hit == 2 ? 3 : hit == 1 ? 2 : 1) : 0;
    if (e->cache) qv->cache_memo = info.prefetch_due ? 1 : 0;
    if (hit == 1 && !writes_nft && !info.prefetch_due && !finalize(e, group, r, view, qv, md_now() + group_deadline_sec(e, group), err)) {
        md_trace_flag(MD_TF_HIT_FRESH); return MD_LANE_REPLY;
    }
    r->len = 0;
    if (hit) return MD_LANE_CACHED;
    return 1u + group;
}
bool md_engine_cached_query(md_engine *e, size_t entry, const md_packet *q, md_packet *r) {
    return md_engine_dispatch(e, entry, q, r) == MD_LANE_REPLY;
}
int md_engine_query(md_engine *e, size_t entry, const md_packet *q, md_packet *r, char *err) {
    md_dns_query qv = { .valid = false };
    return md_engine_query_q(e, entry, q, &qv, r, err);
}
int md_engine_query_q(md_engine *e, size_t entry, const md_packet *q, md_dns_query *qv, md_packet *r, char *err) {
    char scratch_error[MD_ERROR_SIZE] = {0};
    if (!err) err = scratch_error;
    if (!r) return fail(err, "response is required");
    r->len = 0;
    if (!e || !q || !qv || !valid_entry(e, entry)) return fail(err, "invalid fixed splitter entry/query");
    if (e->check) return fail(err, "checked configuration cannot execute queries");
    if (!md_dns_query_ok(q, qv) && md_dns_query_parse(q, qv, err)) return -1;
    unsigned group = route_group(e, entry, qv);
    uint64_t deadline = md_now() + group_deadline_sec(e, group);
    if (filter_aaaa_reply(e, group, q, qv, r)) return 0;
    qv->stats_error = 0;
    if (!e->groups[group].cache_enabled) {
        qv->stats_cache = 0; qv->cache_memo = 0;
        qv->cache_epoch = md_engine_group_epoch(e, group);
        md_trace_mark(MD_T_ENGINE0);
        int rc = resolve(e, group, q, qv, r, deadline, err);
        md_trace_mark(MD_T_ENGINE1);
        if (!rc && !r->len) return fail(err, "upstream completed without a response");
        return rc;
    }
    md_dns_view *view = md_dns_view_scratch();
    if (!view) { qv->stats_error = MD_SE_MEMORY; return fail(err, "out of memory for DNS view"); }
    md_trace_mark(MD_T_ENGINE0);
    md_cache_hit info; bool counted = qv->cache_memo >= 0;
    qv->cache_epoch = md_engine_group_epoch(e, group);
    int hit = md_cache_get_ex(e->cache, q, qv, r, view, md_now(), group,
                              counted ? 0u : MD_CACHE_COUNT | MD_CACHE_CLAIM, &info);
    qv->stats_cache = e->cache ? (hit == 2 ? 3 : hit == 1 ? 2 : 1) : 0;
    bool prefetch = counted ? qv->cache_memo == 1 : info.prefetch_due;
    qv->cache_memo = 0; /* a re-run with the same qv must not prefetch again */
    if (hit == 2) { md_trace_flag(MD_TF_HIT_STALE); refresh_start(e, group, q, qv, false); }
    else if (hit) { md_trace_flag(MD_TF_HIT_FRESH); if (prefetch) refresh_start(e, group, q, qv, true); }
    else { qv->cache_epoch = md_engine_group_epoch(e, group); }
    int rc = hit ? finalize(e, group, r, view, qv, deadline, err) : resolve(e, group, q, qv, r, deadline, err);
    md_trace_mark(MD_T_ENGINE1);
    if (hit) return rc;
    if (!rc && !r->len) return fail(err, "upstream completed without a response");
    return rc;
}
/* Stop foreground queries first. Joining refreshers before freeing immutable
 * routing resources/cache prevents use-after-free during shutdown. */
void md_engine_free(md_engine *e) {
    if (!e) return;
    pthread_mutex_lock(&e->lock); e->stopping = true;
    if (e->wake_ok) pthread_cond_broadcast(&e->wake);
    pthread_mutex_unlock(&e->lock);
    if (e->maintenance_running) pthread_join(e->maintenance, NULL);
    pthread_mutex_lock(&e->lock); refresh_job *jobs = e->jobs; e->jobs = NULL; pthread_mutex_unlock(&e->lock);
    while (jobs) { refresh_job *next = jobs->next; pthread_join(jobs->thread, NULL); free(jobs); jobs = next; }
    /* 退出时保存热点名称（仅名称）；DIVERSION_CACHE_STATS 打印命中/未命中原因计数。 */
    if (e->cache && !e->check && e->runtime_started) {
        if (e->warm_file) (void)warm_save(e);
        if (getenv("DIVERSION_CACHE_STATS")) print_cache_stats(e);
    }
    md_stats_free(e->stats);
    md_trace_close();
    /* 契约测试/诊断：DIVERSION_NFT_STATS=1 时退出前打印 nft 写入计数（默认不打印）。 */
    if (e->groups[0].nft && getenv("DIVERSION_NFT_STATS")) {
        md_nft_stats st; md_nft_get_stats(&st);
        fprintf(stderr, "nftset stats: applies=%llu skipped=%llu transactions=%llu\n",
                (unsigned long long)st.applies, (unsigned long long)st.skipped, (unsigned long long)st.transactions);
    }
    for (size_t i = 0; i < e->override_count; i++) md_domain_free(e->overrides[i].domains);
    free(e->keep); free(e->warm_file); free(e->control_socket); if (e->wake_ok) pthread_cond_destroy(&e->wake);
    for (size_t g = 0; g < MD_MAX_GROUPS; g++) {
        md_domain_free(e->groups[g].domains);
        md_nft_free(e->groups[g].nft);
        free(e->groups[g].upstream.items);
        if (e->groups[g].commit_lock_ok) pthread_rwlock_destroy(&e->groups[g].commit_lock);
    }
    free(e->nft_owners);
    if (e->nft_owner_fd >= 0) close(e->nft_owner_fd);
    free(e->nft_owner_file);
    if (e->nft_owner_lock_ok) pthread_mutex_destroy(&e->nft_owner_lock);
    md_domain_free(e->tunnel); md_cache_free(e->cache); md_nft_free(e->tunnel_nft);
    free(e->listeners);
    pthread_mutex_destroy(&e->lock); free(e);
}
