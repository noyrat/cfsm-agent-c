// SPDX-License-Identifier: MIT
// Copyright (c) 2026 huilang-me
// Copyright (c) 2026 cfsm-agent-c contributors

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "bearssl.h"

#define AGENT_VERSION "0.1.0"
#define CONFIG_SCHEMA "7"
#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

#define MAX_NODES 4
#define MAX_SAMPLES 300
#define MAX_PROBE_HISTORY 6
#define MAX_DISK_DEVICES 64
#define MAX_MOUNT_ENTRIES 128
#define GPU_INFO_CAP 2048
#define PAYLOAD_CAP 65536
#define HTTP_HEADER_CAP 8192
#define HTTP_BODY_CAP 2048
#define WS_RX_CAP 8192
#define WS_MSG_CAP 32768

#define DEFAULT_REPORT_INTERVAL 60
#define DEFAULT_WSS_REPORT_INTERVAL 2
#define WSS_MIN_INTERVAL_SEC 1
#define WSS_MAX_INTERVAL_SEC 5
#define PROBE_INTERVAL_SEC 20
#define ICMP_TIMEOUT_MS 1500
#define TCP_PROBE_TIMEOUT_MS 1500
#define IP_INTERVAL_SEC 600
#define IP_LOOKUP_TIMEOUT_SEC 8
#define IP_ATTEMPT_TIMEOUT_SEC 3
#define IP_WORKER_TIMEOUT_SEC 3
#define NET_TICK_SEC 5
#define HTTP_TIMEOUT_SEC 8
#define WSS_HANDSHAKE_TIMEOUT_SEC 10
#define WSS_NETWORK_RETRY_SEC 60
#define WSS_NETWORK_RETRY_MAX_SEC 300
#define WSS_PROTOCOL_PAUSE_SEC 120
#define WSS_READ_GRACE_SEC 15
#define CONFIG_STATE_INTERVAL_SEC 60
#define FAILURE_THRESHOLD 3
#define FAILURE_DECAY_SEC 1800

static volatile sig_atomic_t g_stop = 0;
static int g_debug = 0;
static int g_ip_family = AF_UNSPEC;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

typedef struct {
    char data[PAYLOAD_CAP];
    size_t len;
} buf_t;

typedef struct {
    char server_id[65];
    char secret[129];
    char worker_url[513];
    char name[129];
    int collect_interval;
    int report_interval;
    char ct[257];
    char cu[257];
    char cm[257];
    char bd[257];
    char node[MAX_NODES][257];
    char iface[257];
    int reset_day;
    char mode[16];
    char ping_mode[16];
    char ua[101];
    int auto_update;
    char update_proxy[257];
    char md5[33];
} cfg_t;

typedef struct {
    char service[64];
    char config_dir[512];
    char config_file[512];
    char traffic_file[512];
    char service_file[512];
    char binary_file[512];
    char lock_file[256];
} paths_t;

typedef struct {
    br_ssl_client_context sc;
    br_x509_minimal_context xc;
    br_sslio_context io;
    unsigned char buf[BR_SSL_BUFSIZE_BIDI];
} tls_ctx_t;

typedef struct {
    int fd_in;
    int fd_out;
    int pid;
    int tls;
    tls_ctx_t *tls_ctx;
    char host[256];
    int port;
} conn_t;

typedef struct {
    int status;
    char date[96];
    char auto_discovery[64];
    char server_id[129];
    char ua[129];
    char wss_mode[32];
    char wss_reason[96];
    char config_md5[65];
    char location[1024];
    long long content_length;
    int chunked;
    char headers[HTTP_HEADER_CAP];
    char body[HTTP_BODY_CAP];
    size_t body_len;
} http_resp_t;

typedef struct {
    uint64_t mem_total, mem_used, swap_total, swap_used;
    uint64_t disk_total, disk_used;
    char loadavg[64];
    int64_t boot_time_ms;
    char os[160];
    char arch[32];
    char kernel[128];
    char cpu_info[256];
    char gpu_info[GPU_INFO_CAP];
    unsigned int disk_major[MAX_DISK_DEVICES];
    unsigned int disk_minor[MAX_DISK_DEVICES];
    int disk_device_count;
    char disk_fingerprint[512];
    int cores;
    int processes;
    int tcp_conn;
    int udp_conn;
} basic_t;

typedef struct {
    int rtt;
    int loss;
    int ok;
} probe_result_t;

typedef struct {
    long long at;
    int rtt;
    int ok;
} probe_sample_t;

typedef struct {
    char target[257];
    probe_sample_t samples[MAX_PROBE_HISTORY];
    int count;
} probe_hist_t;

typedef struct {
    probe_result_t result[8];
    probe_hist_t hist[8];
    char ipv4[64];
    char ipv6[64];
} probe_state_t;

typedef struct {
    char cpu[32], ram_total[32], ram_used[32], swap_total[32], swap_used[32];
    char disk_total[32], disk_used[32];
    char loadavg[64], boot_time[32];
    char net_rx[32], net_tx[32], net_rx_monthly[32], net_tx_monthly[32];
    char net_in_speed[32], net_out_speed[32];
    char processes[32], tcp_conn[32], udp_conn[32];
    double disk_read_bps, disk_write_bps, disk_read_iops, disk_write_iops, disk_await, disk_util;
} metric_t;

typedef struct {
    long long ts;
    long long mono;
    char cpu[32], ram_total[32], ram_used[32], swap_total[32], swap_used[32];
    char net_in_speed[32], net_out_speed[32];
} sample_t;

typedef struct {
    int valid;
    long long anchor_mono_ms;
    long long accurate_at_anchor_ms;
    long long round_trip_ms;
} cal_clock_t;

typedef struct {
    conn_t conn;
    int connected;
    int disabled;
    char url[1024];
    long long dynamic_interval_ms;
    long long retry_at_ms;
    long long pause_until_ms;
    int backoff_sec;
    long long last_config_ms;
    long long last_frame_ms;
    char rxbuf[WS_RX_CAP];
    size_t rxlen;
    char frag[WS_MSG_CAP];
    size_t fraglen;
    int frag_opcode;
} wss_t;

typedef struct {
    cfg_t cfg;
    paths_t paths;
    const char *version;

    long long last_sample_ms;
    long long last_report_ms;
    long long last_post_ms;
    long long last_post_attempt_ms;
    long long last_config_state_ms;
    char last_config_md5[33];

    long long prev_net_ms;
    uint64_t prev_net_rx, prev_net_tx;
    int prev_net_valid;
    long long full_at_ms;
    int full_valid;
    basic_t basic;
    metric_t metrics;

    uint64_t monthly_rx, monthly_tx;
    long long prev_disk_ms;
    uint64_t prev_disk_read, prev_disk_write, prev_disk_read_ops, prev_disk_write_ops;
    uint64_t prev_disk_read_time, prev_disk_write_time, prev_disk_io_ticks;
    char prev_disk_fingerprint[512];
    int prev_disk_valid;

    uint64_t prev_cpu_total, prev_cpu_idle;
    int prev_cpu_valid;
    char cpu[32];

    sample_t samples[MAX_SAMPLES];
    int sample_count;

    probe_state_t probes;
    long long last_probe_ms;
    long long last_ip_ms;

    cal_clock_t clock;

    int discovery_failed;
    int discovery_just_bound;
    int discovery_sync_pending;
    char pending_id[65];

    int failures;
    long long last_failure_ms;
    long long paused_until_ms;
    int backoff_idx;

    http_resp_t report_resp;
    wss_t wss;
} agent_t;

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void logf_(const char *level, const char *fmt, ...) {
    va_list ap;
    fprintf(stdout, "[%s] ", level);
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

#define log_info(...) logf_("INFO", __VA_ARGS__)
#define log_warn(...) logf_("WARN", __VA_ARGS__)
#define log_debug(...) do { if (g_debug) logf_("DEBUG", __VA_ARGS__); } while (0)

static void xstrlcpy(char *dst, const char *src, size_t n) {
    if (!n) return;
    if (!src) src = "";
    size_t len = strlen(src);
    if (len >= n) len = n - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static char *xtrim(char *s) {
    while (s && isspace((unsigned char)*s)) s++;
    if (!s) return (char *)"";
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) e--;
    *e = '\0';
    return s;
}

static int parse_int(const char *s, int def) {
    if (!s) return def;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || *end) return def;
    return (int)v;
}

static long long parse_ll(const char *s, long long def) {
    if (!s) return def;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    if (end == s || *end) return def;
    return v;
}

static uint64_t parse_u64(const char *s, uint64_t def) {
    if (!s) return def;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (end == s || *end) return def;
    return (uint64_t)v;
}

static uint64_t parse_u64_prefix(const char *s, uint64_t def) {
    if (!s) return def;
    while (*s == ' ' || *s == '\t') s++;
    if (!isdigit((unsigned char)*s)) return def;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    return end == s ? def : (uint64_t)v;
}

static long long parse_ll_prefix(const char *s, long long def) {
    if (!s) return def;
    while (*s == ' ' || *s == '\t') s++;
    if (!isdigit((unsigned char)*s) && *s != '-') return def;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    return end == s ? def : v;
}

static void buf_init(buf_t *b) { b->len = 0; b->data[0] = '\0'; }

static void buf_add(buf_t *b, const char *fmt, ...) {
    if (b->len >= PAYLOAD_CAP - 1) return;
    va_list ap;
    va_start(ap, fmt);
    size_t room = PAYLOAD_CAP - b->len;
    int n = vsnprintf(b->data + b->len, room, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n >= room) b->len = PAYLOAD_CAP - 1;
    else b->len += (size_t)n;
    b->data[b->len] = '\0';
}

static void json_escape(buf_t *b, const char *s) {
    if (!s) { buf_add(b, "null"); return; }
    buf_add(b, "\"");
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"': buf_add(b, "\\\""); break;
            case '\\': buf_add(b, "\\\\"); break;
            case '\n': buf_add(b, "\\n"); break;
            case '\r': buf_add(b, "\\r"); break;
            case '\t': buf_add(b, "\\t"); break;
            default:
                if (*p < 0x20) buf_add(b, "\\u%04x", *p);
                else buf_add(b, "%c", *p);
        }
    }
    buf_add(b, "\"");
}

static void json_str_field(buf_t *b, const char *key, const char *value) {
    buf_add(b, "\""); buf_add(b, "%s", key); buf_add(b, "\":");
    json_escape(b, value);
}

typedef struct {
    char data[GPU_INFO_CAP];
    size_t len;
} gpu_buf_t;

static void gpu_add(gpu_buf_t *b, const char *fmt, ...) {
    size_t cap = GPU_INFO_CAP - 2;
    if (b->len >= cap - 1) return;
    va_list ap;
    va_start(ap, fmt);
    size_t room = cap - b->len;
    int n = vsnprintf(b->data + b->len, room, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n >= room) b->len = cap - 1;
    else b->len += (size_t)n;
    b->data[b->len] = '\0';
}

static void gpu_json_str(gpu_buf_t *b, const char *s) {
    if (!s) { gpu_add(b, "null"); return; }
    gpu_add(b, "\"");
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"': gpu_add(b, "\\\""); break;
            case '\\': gpu_add(b, "\\\\"); break;
            case '\n': gpu_add(b, "\\n"); break;
            case '\r': gpu_add(b, "\\r"); break;
            case '\t': gpu_add(b, "\\t"); break;
            default:
                if (*p < 0x20) gpu_add(b, "\\u%04x", *p);
                else gpu_add(b, "%c", *p);
        }
    }
    gpu_add(b, "\"");
}

static int gpu_num(const char *raw, double *out) {
    char tmp[80];
    xstrlcpy(tmp, xtrim((char *)raw), sizeof(tmp));
    size_t n = strlen(tmp);
    if (n >= 2 && tmp[0] == '[' && tmp[n - 1] == ']') {
        tmp[n - 1] = '\0';
        memmove(tmp, tmp + 1, strlen(tmp));
    }
    if (!*tmp || !strcasecmp(tmp, "N/A") || !strcasecmp(tmp, "NOT SUPPORTED")) return 0;
    char *end = NULL;
    double v = strtod(tmp, &end);
    if (end == tmp) return 0;
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end) return 0;
    *out = v;
    return 1;
}

static int gpu_split_csv(char *s, char **parts, int max) {
    int n = 0;
    if (max < 1) return 0;
    parts[n++] = s;
    for (char *p = s; *p; p++) {
        if (*p == ',') {
            *p = '\0';
            if (n < max) parts[n++] = p + 1;
        }
    }
    return n;
}

static void gpu_append_name(char *dst, size_t cap, char *part) {
    size_t used = strlen(dst);
    if (used + 1 >= cap) return;
    if (used) dst[used++] = ',';
    xstrlcpy(dst + used, part, cap - used);
}

static void gpu_append_row(char *line, int tail, gpu_buf_t *b, int *count) {
    char *parts[32];
    int n = gpu_split_csv(line, parts, 32);
    if (tail < 1 || n < tail + 2) return;
    char id[64] = "", name[256] = "";
    xstrlcpy(id, xtrim(parts[0]), sizeof(id));
    for (int i = 1; i < n - tail; i++) gpu_append_name(name, sizeof(name), parts[i]);
    char *trimmed_name = xtrim(name);
    if (trimmed_name != name) memmove(name, trimmed_name, strlen(trimmed_name) + 1);
    double v[5] = {0, 0, 0, 0, 0};
    int have[5] = {0, 0, 0, 0, 0};
    for (int i = 0; i < tail && i < 5; i++) have[i] = gpu_num(parts[n - tail + i], &v[i]);
    if (*count == 0) gpu_add(b, "[");
    else gpu_add(b, ",");
    gpu_add(b, "{\"name\":");
    gpu_json_str(b, name);
    gpu_add(b, ",\"info\":");
    if (have[0]) gpu_add(b, "%.15g", v[0]); else gpu_add(b, "null");
    gpu_add(b, ",\"id\":");
    gpu_json_str(b, id);
    if (tail >= 5) {
        static const char *keys[4] = {"mem_used", "mem_total", "sm_clock", "power"};
        for (int i = 1; i <= 4; i++) if (have[i]) gpu_add(b, ",\"%s\":%.15g", keys[i - 1], v[i]);
    }
    gpu_add(b, "}");
    (*count)++;
}

static void collect_gpu(char *out, size_t cap) {
    *out = '\0';
    gpu_buf_t b;
    b.len = 0;
    b.data[0] = '\0';
    static const char *queries[2] = {
        "nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,clocks.sm,power.draw --format=csv,noheader,nounits 2>/dev/null",
        "nvidia-smi --query-gpu=index,name,utilization.gpu --format=csv,noheader,nounits 2>/dev/null"
    };
    for (int q = 0; q < 2 && b.len == 0; q++) {
        FILE *fp = popen(queries[q], "r");
        if (!fp) continue;
        char line[1024];
        int count = 0;
        while (fgets(line, sizeof(line), fp)) {
            char *p = xtrim(line);
            if (*p) gpu_append_row(p, q == 0 ? 5 : 1, &b, &count);
        }
        pclose(fp);
        if (count && b.len + 1 < GPU_INFO_CAP) {
            b.data[b.len++] = ']';
            b.data[b.len] = '\0';
        } else if (!count) { b.len = 0; b.data[0] = '\0'; }
    }
    if (!b.len) {
        FILE *fp = popen("rocm-smi --showproductname --showuse 2>/dev/null", "r");
        if (fp) {
            char line[256];
            if (fgets(line, sizeof(line), fp) && *xtrim(line))
                gpu_add(&b, "[{\"name\":\"AMD ROCm GPU\",\"info\":0,\"id\":\"0\"}]");
            pclose(fp);
        }
    }
    if (b.len) xstrlcpy(out, b.data, cap);
}

static void random_bytes(void *out, size_t n) {
    unsigned char *p = out;
    ssize_t got = getrandom(p, n, 0);
    if (got == (ssize_t)n) return;
    FILE *f = fopen("/dev/urandom", "rb");
    if (f && fread(p, 1, n, f) == n) { fclose(f); return; }
    if (f) fclose(f);
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)rand();
}

static const char b64_alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t base64_encode(const unsigned char *in, size_t len, char *out, size_t outsz) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) v |= in[i + 2];
        if (o + 4 >= outsz) break;
        out[o++] = b64_alpha[(v >> 18) & 63];
        out[o++] = b64_alpha[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? b64_alpha[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? b64_alpha[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}

typedef struct {
    uint32_t h[5];
    uint64_t len;
    unsigned char block[64];
    size_t idx;
} sha1_ctx;

static void sha1_transform(sha1_ctx *ctx, const unsigned char *p) {
    uint32_t w[80], a = ctx->h[0], b = ctx->h[1], cc = ctx->h[2], d = ctx->h[3], e = ctx->h[4];
    for (int i = 0; i < 16; i++) w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) | ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
    for (int i = 16; i < 80; i++) {
        uint32_t v = w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16];
        w[i] = (v << 1) | (v >> 31);
    }
    for (int i = 0; i < 80; i++) {
        uint32_t k, t;
        if (i < 20) { k = 0x5a827999; t = (b & cc) | (~b & d); }
        else if (i < 40) { k = 0x6ed9eba1; t = b ^ cc ^ d; }
        else if (i < 60) { k = 0x8f1bbcdc; t = (b & cc) | (b & d) | (cc & d); }
        else { k = 0xca62c1d6; t = b ^ cc ^ d; }
        t = (a << 5 | a >> 27) + t + e + k + w[i];
        e = d; d = cc; cc = (b << 30) | (b >> 2); b = a; a = t;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += cc; ctx->h[3] += d; ctx->h[4] += e;
}

static void sha1_init(sha1_ctx *c) {
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe;
    c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0;
    c->len = 0; c->idx = 0;
}

static void sha1_update(sha1_ctx *c, const void *data, size_t len) {
    const unsigned char *p = data;
    c->len += len;
    while (len) {
        size_t n = 64 - c->idx;
        if (n > len) n = len;
        memcpy(c->block + c->idx, p, n);
        c->idx += n; p += n; len -= n;
        if (c->idx == 64) { sha1_transform(c, c->block); c->idx = 0; }
    }
}

static void sha1_final(sha1_ctx *c, unsigned char out[20]) {
    uint64_t bits = c->len * 8;
    unsigned char pad = 0x80;
    sha1_update(c, &pad, 1);
    pad = 0;
    while (c->idx != 56) sha1_update(c, &pad, 1);
    unsigned char tail[8];
    for (int i = 0; i < 8; i++) tail[i] = (unsigned char)(bits >> (56 - i * 8));
    sha1_update(c, tail, 8);
    for (int i = 0; i < 5; i++) {
        out[i*4] = (unsigned char)(c->h[i] >> 24);
        out[i*4+1] = (unsigned char)(c->h[i] >> 16);
        out[i*4+2] = (unsigned char)(c->h[i] >> 8);
        out[i*4+3] = (unsigned char)c->h[i];
    }
}

static const char *header_get(const char *headers, const char *name) {
    if (!headers || !name) return NULL;
    static char value[2048];
    size_t namelen = strlen(name);
    const char *line = headers;
    while (line && *line) {
        const char *end = strstr(line, "\r\n");
        size_t len = end ? (size_t)(end - line) : strlen(line);
        if (len > namelen && strncasecmp(line, name, namelen) == 0 && line[namelen] == ':') {
            const char *v = line + namelen + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t vlen = end ? (size_t)(end - v) : strlen(v);
            while (vlen && (v[vlen-1] == ' ' || v[vlen-1] == '\t')) vlen--;
            if (vlen >= sizeof(value)) vlen = sizeof(value) - 1;
            memcpy(value, v, vlen);
            value[vlen] = '\0';
            return value;
        }
        if (!end) break;
        line = end + 2;
    }
    return NULL;
}

static int header_has_token(const char *headers, const char *name, const char *token) {
    const char *v = header_get(headers, name);
    if (!v) return 0;
    char copy[512];
    xstrlcpy(copy, v, sizeof(copy));
    for (char *p = strtok(copy, ","); p; p = strtok(NULL, ",")) {
        char *t = xtrim(p);
        if (strcasecmp(t, token) == 0) return 1;
    }
    return 0;
}

static long long parse_http_date_ms(const char *raw) {
    if (!raw || !*raw) return 0;
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    const char *p = strptime(raw, "%a, %d %b %Y %H:%M:%S GMT", &tm);
    if (!p) p = strptime(raw, "%A, %d-%b-%y %H:%M:%S GMT", &tm);
    if (!p) p = strptime(raw, "%a %b %e %H:%M:%S %Y", &tm);
    if (!p) return 0;
    return (long long)timegm(&tm) * 1000;
}

static void url_decode(const char *src, char *dst, size_t dstsz) {
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && o + 1 < dstsz; p++) {
        if (*p == '%' && isxdigit(p[1]) && isxdigit(p[2])) {
            char hex[3] = { (char)p[1], (char)p[2], 0 };
            dst[o++] = (char)strtol(hex, NULL, 16);
            p += 2;
        } else if (*p == '+') dst[o++] = ' ';
        else dst[o++] = (char)*p;
    }
    dst[o] = '\0';
}

static void url_encode(const char *src, char *dst, size_t dstsz) {
    size_t o = 0;
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        if (isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '~') {
            if (o + 1 >= dstsz) break;
            dst[o++] = (char)*p;
        } else {
            if (o + 3 >= dstsz) break;
            dst[o++] = '%'; dst[o++] = hex[*p >> 4]; dst[o++] = hex[*p & 15];
        }
    }
    dst[o] = '\0';
}

typedef struct {
    char scheme[16];
    char host[256];
    int port;
    char path[1024];
    char hostport[320];
} url_t;

static int parse_url(const char *raw, url_t *u) {
    memset(u, 0, sizeof(*u));
    if (!raw) return -1;
    const char *p = raw;
    const char *sep = strstr(p, "://");
    if (!sep) return -1;
    size_t sl = (size_t)(sep - p);
    if (sl >= sizeof(u->scheme)) return -1;
    memcpy(u->scheme, p, sl); u->scheme[sl] = '\0';
    for (char *c = u->scheme; *c; c++) *c = (char)tolower((unsigned char)*c);
    p = sep + 3;
    const char *endhost = strpbrk(p, "/?#");
    size_t hlen = endhost ? (size_t)(endhost - p) : strlen(p);
    if (!hlen || hlen >= sizeof(u->host)) return -1;
    char hostport[320];
    if (hlen >= sizeof(hostport)) return -1;
    memcpy(hostport, p, hlen); hostport[hlen] = '\0';
    if (hostport[0] == '[') {
        char *rb = strchr(hostport, ']');
        if (!rb) return -1;
        size_t hl = (size_t)(rb - hostport - 1);
        if (hl >= sizeof(u->host)) return -1;
        memcpy(u->host, hostport + 1, hl); u->host[hl] = '\0';
        if (rb[1] == ':') u->port = atoi(rb + 2);
    } else {
        char *colon = strrchr(hostport, ':');
        if (colon) {
            size_t hl = (size_t)(colon - hostport);
            if (hl >= sizeof(u->host)) return -1;
            memcpy(u->host, hostport, hl); u->host[hl] = '\0';
            u->port = atoi(colon + 1);
        } else {
            xstrlcpy(u->host, hostport, sizeof(u->host));
        }
    }
    if (u->port <= 0 || u->port > 65535) {
        u->port = (strcmp(u->scheme, "https") == 0 || strcmp(u->scheme, "wss") == 0) ? 443 : 80;
        snprintf(u->hostport, sizeof(u->hostport), "%s:%d", u->host, u->port);
    } else {
        snprintf(u->hostport, sizeof(u->hostport), "%s:%d", u->host, u->port);
    }
    if (endhost && (*endhost == '/' || *endhost == '?')) {
        xstrlcpy(u->path, endhost, sizeof(u->path));
    } else {
        xstrlcpy(u->path, "/", sizeof(u->path));
    }
    return 0;
}

static void close_conn(conn_t *c) {
    if (!c) return;
    if (c->tls_ctx) {
        br_sslio_close(&c->tls_ctx->io);
        free(c->tls_ctx);
        c->tls_ctx = NULL;
    }
    if (c->pid > 0) {
        int st = 0;
        if (waitpid(c->pid, &st, WNOHANG) == 0) {
            kill(c->pid, SIGTERM);
            waitpid(c->pid, &st, WNOHANG);
        }
        c->pid = 0;
    }
    if (c->fd_in >= 0 && c->fd_in != c->fd_out) close(c->fd_in);
    if (c->fd_out >= 0) close(c->fd_out);
    c->fd_in = c->fd_out = -1;
}

static int conn_connect_tcp(const char *host, int port, int timeout_sec) {
    struct addrinfo hints, *res = NULL, *cur;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = g_ip_family;
    hints.ai_socktype = SOCK_STREAM;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0) return -1;
    int fd = -1;
    for (cur = res; cur; cur = cur->ai_next) {
        fd = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        if (connect(fd, cur->ai_addr, cur->ai_addrlen) == 0) break;
        if (errno != EINPROGRESS && errno != EALREADY) { close(fd); fd = -1; continue; }
        struct pollfd pfd = { fd, POLLOUT, 0 };
        int rc = poll(&pfd, 1, timeout_sec * 1000);
        if (rc <= 0) { close(fd); fd = -1; continue; }
        socklen_t len = sizeof(int);
        int soerr = 0;
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len);
        if (soerr == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd >= 0) {
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    return fd;
}

typedef struct {
    unsigned char *data;
    size_t len, cap;
} ca_blob_t;

static br_x509_trust_anchor *g_tas;
static size_t g_ntas;

static void ca_blob_append(void *ctx, const void *buf, size_t len) {
    ca_blob_t *b = ctx;
    if (b->len + len > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->len + len) cap *= 2;
        unsigned char *p = realloc(b->data, cap);
        if (!p) return;
        b->data = p;
        b->cap = cap;
    }
    memcpy(b->data + b->len, buf, len);
    b->len += len;
}

static unsigned char *ca_dup(const unsigned char *src, size_t len) {
    unsigned char *p = malloc(len);
    if (p) memcpy(p, src, len);
    return p;
}

static void add_trust_anchor(const unsigned char *der, size_t len) {
    br_x509_decoder_context dc;
    ca_blob_t dn = {0};
    br_x509_decoder_init(&dc, ca_blob_append, &dn);
    br_x509_decoder_push(&dc, der, len);
    br_x509_pkey *pk = br_x509_decoder_get_pkey(&dc);
    if (!pk) { free(dn.data); return; }
    br_x509_trust_anchor ta;
    memset(&ta, 0, sizeof(ta));
    ta.dn.data = dn.data;
    ta.dn.len = dn.len;
    ta.flags = br_x509_decoder_isCA(&dc) ? BR_X509_TA_CA : 0;
    if (pk->key_type == BR_KEYTYPE_RSA) {
        ta.pkey.key_type = BR_KEYTYPE_RSA;
        ta.pkey.key.rsa.n = ca_dup(pk->key.rsa.n, pk->key.rsa.nlen);
        ta.pkey.key.rsa.nlen = pk->key.rsa.nlen;
        ta.pkey.key.rsa.e = ca_dup(pk->key.rsa.e, pk->key.rsa.elen);
        ta.pkey.key.rsa.elen = pk->key.rsa.elen;
        if (!ta.pkey.key.rsa.n || !ta.pkey.key.rsa.e) goto fail;
    } else if (pk->key_type == BR_KEYTYPE_EC) {
        ta.pkey.key_type = BR_KEYTYPE_EC;
        ta.pkey.key.ec.curve = pk->key.ec.curve;
        ta.pkey.key.ec.q = ca_dup(pk->key.ec.q, pk->key.ec.qlen);
        ta.pkey.key.ec.qlen = pk->key.ec.qlen;
        if (!ta.pkey.key.ec.q) goto fail;
    } else goto fail;
    br_x509_trust_anchor *p = realloc(g_tas, (g_ntas + 1) * sizeof(*g_tas));
    if (!p) goto fail;
    g_tas = p;
    g_tas[g_ntas++] = ta;
    return;
fail:
    if (ta.pkey.key_type == BR_KEYTYPE_RSA) {
        free(ta.pkey.key.rsa.n);
        free(ta.pkey.key.rsa.e);
    } else if (ta.pkey.key_type == BR_KEYTYPE_EC) free(ta.pkey.key.ec.q);
    free(ta.dn.data);
}

static int load_trust_anchors(void) {
    if (g_tas) return g_ntas > 0;
    static const char *paths[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/tls/certs/ca-bundle.crt"
    };
    FILE *f = NULL;
    char *data = NULL;
    size_t len = 0;
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        f = fopen(paths[i], "rb");
        if (f) break;
    }
    if (!f) return 0;
    if (fseek(f, 0, SEEK_END) == 0) {
        long n = ftell(f);
        if (n > 0) {
            rewind(f);
            data = malloc((size_t)n + 1);
            if (data) len = fread(data, 1, (size_t)n, f);
        }
    }
    fclose(f);
    if (!data || !len) { free(data); return 0; }
    br_pem_decoder_context pc;
    br_pem_decoder_init(&pc);
    ca_blob_t cert = {0};
    int in_cert = 0;
    const unsigned char *p = (const unsigned char *)data;
    size_t left = len;
    while (left > 0) {
        size_t used = br_pem_decoder_push(&pc, p, left);
        p += used;
        left -= used;
        int ev = br_pem_decoder_event(&pc);
        if (ev == BR_PEM_BEGIN_OBJ) {
            const char *name = br_pem_decoder_name(&pc);
            in_cert = !strcmp(name, "CERTIFICATE") || !strcmp(name, "X509 CERTIFICATE");
            cert.len = 0;
            br_pem_decoder_setdest(&pc, in_cert ? ca_blob_append : NULL, in_cert ? &cert : NULL);
        } else if (ev == BR_PEM_END_OBJ) {
            if (in_cert && cert.len) add_trust_anchor(cert.data, cert.len);
            cert.len = 0;
            in_cert = 0;
        } else if (ev == BR_PEM_ERROR) {
            break;
        }
    }
    free(cert.data);
    free(data);
    return g_ntas > 0;
}

static int bearssl_low_read(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    while (len > 0) {
        ssize_t n = read(fd, buf, len);
        if (n > 0) return (int)n;
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int bearssl_low_write(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n > 0) return (int)n;
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int conn_open_openssl(conn_t *c, const url_t *u, int timeout_sec) {
    memset(c, 0, sizeof(*c));
    c->fd_in = c->fd_out = -1;
    xstrlcpy(c->host, u->host, sizeof(c->host));
    c->port = u->port;
    c->tls = (strcmp(u->scheme, "https") == 0 || strcmp(u->scheme, "wss") == 0);
    if (!c->tls) {
        int fd = conn_connect_tcp(u->host, u->port, timeout_sec);
        if (fd < 0) return -1;
        c->fd_in = c->fd_out = fd;
        return 0;
    }
    int in[2], out[2];
    if (pipe(in) != 0) return -1;
    if (pipe(out) != 0) { close(in[0]); close(in[1]); return -1; }
    pid_t pid = fork();
    if (pid < 0) {
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(in[0], STDIN_FILENO);
        dup2(out[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) dup2(devnull, STDERR_FILENO);
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        char hostport[320];
        snprintf(hostport, sizeof(hostport), "%s:%d", u->host, u->port);
        char *ov[16];
        int oi = 0;
        ov[oi++] = (char *)"openssl";
        ov[oi++] = (char *)"s_client";
        ov[oi++] = (char *)"-quiet";
        ov[oi++] = (char *)"-ign_eof";
        if (g_ip_family == AF_INET) ov[oi++] = (char *)"-4";
        else if (g_ip_family == AF_INET6) ov[oi++] = (char *)"-6";
        ov[oi++] = (char *)"-connect";
        ov[oi++] = hostport;
        ov[oi++] = (char *)"-servername";
        ov[oi++] = (char *)u->host;
        if (!getenv("CFSM_INSECURE_TLS")) {
            ov[oi++] = (char *)"-verify_return_error";
            ov[oi++] = (char *)"-verify_hostname";
            ov[oi++] = (char *)u->host;
        }
        ov[oi] = NULL;
        execvp("openssl", ov);
        _exit(127);
    }
    close(in[0]); close(out[1]);
    c->fd_in = in[1];
    c->fd_out = out[0];
    c->pid = pid;
    int flags = fcntl(c->fd_out, F_GETFL, 0);
    fcntl(c->fd_out, F_SETFL, flags | O_NONBLOCK);
    return 0;
}

static int conn_open(conn_t *c, const url_t *u, int timeout_sec) {
    memset(c, 0, sizeof(*c));
    c->fd_in = c->fd_out = -1;
    xstrlcpy(c->host, u->host, sizeof(c->host));
    c->port = u->port;
    c->tls = (strcmp(u->scheme, "https") == 0 || strcmp(u->scheme, "wss") == 0);
    if (!c->tls) {
        int fd = conn_connect_tcp(u->host, u->port, timeout_sec);
        if (fd < 0) return -1;
        c->fd_in = c->fd_out = fd;
        return 0;
    }
    if (getenv("CFSM_INSECURE_TLS")) return conn_open_openssl(c, u, timeout_sec);
    if (!load_trust_anchors()) {
        log_debug("no CA trust anchors found");
        return -1;
    }
    int fd = conn_connect_tcp(u->host, u->port, timeout_sec);
    if (fd < 0) return -1;
    c->fd_in = c->fd_out = fd;
    tls_ctx_t *t = calloc(1, sizeof(*t));
    if (!t) { close(fd); c->fd_in = c->fd_out = -1; return -1; }
    c->tls_ctx = t;
    br_ssl_client_init_full(&t->sc, &t->xc, g_tas, g_ntas);
    br_ssl_engine_set_versions(&t->sc.eng, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_buffer(&t->sc.eng, t->buf, sizeof(t->buf), 1);
    br_ssl_client_reset(&t->sc, u->host, 0);
    br_sslio_init(&t->io, &t->sc.eng, bearssl_low_read, &c->fd_in, bearssl_low_write, &c->fd_in);
    struct timeval tv;
    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    tv.tv_sec = 8;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return 0;
}

static int conn_write_all(conn_t *c, const char *data, size_t len) {
    if (c->tls_ctx) {
        if (br_sslio_write_all(&c->tls_ctx->io, data, len) < 0) return -1;
        return br_sslio_flush(&c->tls_ctx->io);
    }
    size_t off = 0;
    while (off < len) {
        struct pollfd pfd = { c->fd_in, POLLOUT, 0 };
        int rc = poll(&pfd, 1, 1000);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return -1;
        ssize_t n = write(c->fd_in, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void conn_shutdown_input(conn_t *c) {
    if (c->tls_ctx) return;
    if (c->fd_in < 0) return;
    shutdown(c->fd_in, SHUT_WR);
    if (c->fd_in != c->fd_out) { close(c->fd_in); c->fd_in = -1; }
}

static int conn_read_some(conn_t *c, char *buf, size_t cap, int timeout_ms) {
    if (c->fd_out < 0) return -1;
    if (c->tls_ctx) {
        if (timeout_ms <= 0) return 0;
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(c->fd_in, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int n = br_sslio_read(&c->tls_ctx->io, buf, cap);
        return n < 0 ? -1 : n;
    }
    struct pollfd pfd = { c->fd_out, POLLIN, 0 };
    int rc = poll(&pfd, 1, timeout_ms);
    if (rc < 0 && errno == EINTR) return -2;
    if (rc <= 0) return rc == 0 ? 0 : -1;
    ssize_t n = read(c->fd_out, buf, cap);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return -2;
    return (int)n;
}

static int conn_read_until(conn_t *c, buf_t *b, const char *marker, int timeout_ms) {
    long long deadline = now_ms() + timeout_ms;
    while (now_ms() < deadline) {
        if (marker && strstr(b->data, marker)) return 1;
        if (b->len >= PAYLOAD_CAP - 1) return -1;
        char tmp[4096];
        int n = conn_read_some(c, tmp, sizeof(tmp), (int)(deadline - now_ms()));
        if (n == -2) continue;
        if (n <= 0) return n == 0 ? 0 : -1;
        size_t room = PAYLOAD_CAP - b->len - 1;
        size_t cp = (size_t)n < room ? (size_t)n : room;
        memcpy(b->data + b->len, tmp, cp);
        b->len += cp;
        b->data[b->len] = '\0';
    }
    return 0;
}

static void dechunk_body(const char *input, char *out, size_t outsz) {
    size_t o = 0;
    const char *p = input;
    while (*p && o < outsz - 1) {
        while (*p == '\r' || *p == '\n') p++;
        char *end = NULL;
        long n = strtol(p, &end, 16);
        if (end == p || n <= 0) break;
        p = end;
        while (*p == '\r' || *p == '\n') p++;
        size_t take = (size_t)n;
        if (take > outsz - 1 - o) take = outsz - 1 - o;
        memcpy(out + o, p, take);
        o += take;
        p += (size_t)n;
    }
    out[o] = '\0';
}

static void parse_http_resp(buf_t *raw, http_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    char *sep = strstr(raw->data, "\r\n\r\n");
    if (!sep) return;
    size_t hlen = (size_t)(sep - raw->data);
    if (hlen >= sizeof(resp->headers)) hlen = sizeof(resp->headers) - 1;
    memcpy(resp->headers, raw->data, hlen);
    resp->headers[hlen] = '\0';
    int status = 0;
    sscanf(raw->data, " HTTP/%*d.%*d %d", &status);
    if (!status) sscanf(raw->data, "HTTP/%*d.%*d %d", &status);
    resp->status = status;
    const char *v;
#define GET_HEADER(field, name) do { v = header_get(resp->headers, name); if (v) xstrlcpy(resp->field, v, sizeof(resp->field)); } while (0)
    GET_HEADER(date, "Date");
    GET_HEADER(auto_discovery, "X-CFSM-Auto-Discovery");
    GET_HEADER(server_id, "X-CFSM-Server-Id");
    GET_HEADER(ua, "X-Ua");
    GET_HEADER(wss_mode, "X-Agent-Wss-Mode");
    GET_HEADER(wss_reason, "X-Agent-Wss-Reason");
    GET_HEADER(config_md5, "X-Agent-Config-Md5");
    GET_HEADER(location, "Location");
#undef GET_HEADER
    v = header_get(resp->headers, "Content-Length");
    resp->content_length = v ? parse_ll(v, -1) : -1;
    v = header_get(resp->headers, "Transfer-Encoding");
    resp->chunked = v && strcasestr(v, "chunked") ? 1 : 0;
    const char *body = sep + 4;
    size_t body_len = strlen(body);
    if (resp->content_length > 0 && (size_t)resp->content_length < body_len) body_len = (size_t)resp->content_length;
    if (resp->chunked) {
        dechunk_body(body, resp->body, sizeof(resp->body));
    } else {
        if (body_len >= sizeof(resp->body)) body_len = sizeof(resp->body) - 1;
        memcpy(resp->body, body, body_len);
        resp->body[body_len] = '\0';
    }
    resp->body_len = strlen(resp->body);
}

static char *json_value_ptr(const char *json, const char *key) {
    if (!json || !key) return NULL;
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = strstr(json, needle);
    while (p) {
        const char *after = p + strlen(needle);
        while (*after == ' ' || *after == '\t' || *after == '\r' || *after == '\n') after++;
        if (*after == ':') {
            after++;
            while (*after == ' ' || *after == '\t') after++;
            return (char *)after;
        }
        p = strstr(after, needle);
    }
    return NULL;
}

static int json_get_str(const char *json, const char *key, char *out, size_t outsz) {
    const char *p = json_value_ptr(json, key);
    if (!p || *p != '"') return 0;
    p++;
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < outsz) {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
                case 'n': out[o++] = '\n'; break;
                case 'r': out[o++] = '\r'; break;
                case 't': out[o++] = '\t'; break;
                case 'b': out[o++] = '\b'; break;
                case 'f': out[o++] = '\f'; break;
                case 'u': {
                    unsigned cp = 0;
                    for (int i = 0; i < 4 && p[1]; i++) cp = cp * 16 + (unsigned)((isdigit(p[1]) ? p[1] - '0' : (tolower(p[1]) - 'a' + 10)));
                    p += 4;
                    if (cp < 128) out[o++] = (char)cp;
                    else out[o++] = '?';
                    break;
                }
                default: out[o++] = *p; break;
            }
            p++;
        } else {
            out[o++] = *p++;
        }
    }
    out[o] = '\0';
    return *p == '"';
}

static int json_get_obj(const char *json, const char *key, char *out, size_t outsz) {
    const char *p = json_value_ptr(json, key);
    if (!p || *p != '{' || !outsz) return 0;
    int depth = 0, in_string = 0, escaped = 0;
    size_t o = 0;
    for (const char *q = p; *q; q++) {
        char c = *q;
        if (o + 1 >= outsz) { out[o] = '\0'; return 0; }
        out[o++] = c;
        if (in_string) {
            if (escaped) escaped = 0;
            else if (c == '\\') escaped = 1;
            else if (c == '"') in_string = 0;
            continue;
        }
        if (c == '"') in_string = 1;
        else if (c == '{') depth++;
        else if (c == '}') {
            depth--;
            if (depth == 0) { out[o] = '\0'; return 1; }
        }
    }
    out[0] = '\0';
    return 0;
}

static long long json_get_int(const char *json, const char *key, long long def) {
    const char *p = json_value_ptr(json, key);
    if (!p) return def;
    return parse_ll_prefix(p, def);
}

static int json_get_bool(const char *json, const char *key, int def) {
    const char *p = json_value_ptr(json, key);
    if (!p) return def;
    if (strncmp(p, "true", 4) == 0) return 1;
    if (strncmp(p, "false", 5) == 0) return 0;
    return def;
}

static int http_request(agent_t *a, const char *rawurl, const char *method, const char *body,
                        const char *extra_headers, const char *ua, http_resp_t *resp, int timeout_sec) {
    (void)a;
    url_t u;
    if (parse_url(rawurl, &u) != 0) return -1;
    if (strcmp(u.scheme, "http") != 0 && strcmp(u.scheme, "https") != 0) return -1;
    conn_t c;
    if (conn_open(&c, &u, timeout_sec) != 0) return -1;

    char req[PAYLOAD_CAP];
    int n = snprintf(req, sizeof(req),
        "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n",
        method, u.path[0] ? u.path : "/", u.hostport, ua ? ua : "cfsm");
    if (n < 0 || (size_t)n >= sizeof(req)) { close_conn(&c); return -1; }
    if (extra_headers) {
        size_t l = strlen(req);
        size_t e = strlen(extra_headers);
        if (l + e >= sizeof(req)) { close_conn(&c); return -1; }
        memcpy(req + l, extra_headers, e);
        req[l + e] = '\0';
    }
    if (body) {
        char cl[64];
        snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n", strlen(body));
        strcat(req, cl);
    }
    strcat(req, "\r\n");
    if (body) strcat(req, body);
    if (conn_write_all(&c, req, strlen(req)) != 0) { close_conn(&c); return -1; }
    conn_shutdown_input(&c);

    buf_t raw;
    buf_init(&raw);
    long long deadline = now_ms() + timeout_sec * 1000;
    while (now_ms() < deadline) {
        char tmp[4096];
        int r = conn_read_some(&c, tmp, sizeof(tmp), (int)(deadline - now_ms()));
        if (r == -2) continue;
        if (r <= 0) break;
        size_t room = PAYLOAD_CAP - raw.len - 1;
        size_t cp = (size_t)r < room ? (size_t)r : room;
        memcpy(raw.data + raw.len, tmp, cp);
        raw.len += cp;
        raw.data[raw.len] = '\0';
        if (strstr(raw.data, "\r\n\r\n")) {
            http_resp_t probe;
            parse_http_resp(&raw, &probe);
            if (probe.content_length >= 0 && strlen(strstr(raw.data, "\r\n\r\n") + 4) >= (size_t)probe.content_length) break;
        }
    }
    close_conn(&c);
    parse_http_resp(&raw, resp);
    return resp->status;
}

static void normalize_mode(char *mode) {
    char tmp[16];
    xstrlcpy(tmp, mode, sizeof(tmp));
    for (char *p = tmp; *p; p++) *p = (char)tolower((unsigned char)*p);
    if (!*tmp || !strcmp(tmp, "wss") || !strcmp(tmp, "websocket")) xstrlcpy(mode, "auto", 16);
    else if (!strcmp(tmp, "post") || !strcmp(tmp, "http")) xstrlcpy(mode, "http", 16);
    else xstrlcpy(mode, "auto", 16);
}

static void normalize_ping(char *mode) {
    char tmp[16];
    xstrlcpy(tmp, mode, sizeof(tmp));
    for (char *p = tmp; *p; p++) *p = (char)tolower((unsigned char)*p);
    if (!strcmp(tmp, "icmp")) xstrlcpy(mode, "icmp", 16);
    else xstrlcpy(mode, "tcp", 16);
}

static int valid_ua(const char *s) {
    static const char *allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.-/,:;()+=@#*?~";
    if (!s || !*s || strlen(s) > 100) return 0;
    for (const char *p = s; *p; p++) if (!strchr(allowed, *p)) return 0;
    return 1;
}

static void normalize_config(cfg_t *cfg) {
    if (cfg->collect_interval < 0) cfg->collect_interval = 0;
    if (cfg->report_interval < 1) cfg->report_interval = DEFAULT_REPORT_INTERVAL;
    if (cfg->collect_interval > 0 && cfg->report_interval < cfg->collect_interval) cfg->report_interval = cfg->collect_interval;
    if (cfg->reset_day < 0 || cfg->reset_day > 31) cfg->reset_day = 1;
    normalize_mode(cfg->mode);
    normalize_ping(cfg->ping_mode);
    if (!valid_ua(cfg->ua)) xstrlcpy(cfg->ua, "cfsm", sizeof(cfg->ua));
    if (!*cfg->md5) xstrlcpy(cfg->md5, "none", sizeof(cfg->md5));
}

static void config_defaults(cfg_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->collect_interval = 0;
    cfg->report_interval = DEFAULT_REPORT_INTERVAL;
    cfg->reset_day = 1;
    xstrlcpy(cfg->mode, "auto", sizeof(cfg->mode));
    xstrlcpy(cfg->ping_mode, "tcp", sizeof(cfg->ping_mode));
    xstrlcpy(cfg->ua, "cfsm", sizeof(cfg->ua));
    xstrlcpy(cfg->md5, "none", sizeof(cfg->md5));
}

static void parse_kv_file(const char *path, void (*cb)(const char *, const char *, void *), void *ctx) {
    FILE *f = fopen(path, "rb");
    if (!f) return;
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        char *s = xtrim(line);
        if (!*s || *s == '#') continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = xtrim(s);
        char *v = xtrim(eq + 1);
        size_t vl = strlen(v);
        if (vl >= 2 && v[0] == '"' && v[vl-1] == '"') { v[vl-1] = '\0'; v++; }
        cb(k, v, ctx);
    }
    fclose(f);
}

static void cfg_str(cfg_t *cfg, const char *key, const char *value, size_t value_len) {
    struct { const char *k; char *p; size_t n; } map[] = {
        {"SERVER_ID", cfg->server_id, sizeof(cfg->server_id)},
        {"SECRET", cfg->secret, sizeof(cfg->secret)},
        {"WORKER_URL", cfg->worker_url, sizeof(cfg->worker_url)},
        {"NAME", cfg->name, sizeof(cfg->name)},
        {"CT_NODE", cfg->ct, sizeof(cfg->ct)},
        {"CU_NODE", cfg->cu, sizeof(cfg->cu)},
        {"CM_NODE", cfg->cm, sizeof(cfg->cm)},
        {"BD_NODE", cfg->bd, sizeof(cfg->bd)},
        {"NODE_1", cfg->node[0], sizeof(cfg->node[0])},
        {"NODE_2", cfg->node[1], sizeof(cfg->node[1])},
        {"NODE_3", cfg->node[2], sizeof(cfg->node[2])},
        {"NODE_4", cfg->node[3], sizeof(cfg->node[3])},
        {"INTERFACE", cfg->iface, sizeof(cfg->iface)},
        {"CONNECTION_MODE", cfg->mode, sizeof(cfg->mode)},
        {"PING_MODE", cfg->ping_mode, sizeof(cfg->ping_mode)},
        {"UA", cfg->ua, sizeof(cfg->ua)},
        {"UPDATE_PROXY", cfg->update_proxy, sizeof(cfg->update_proxy)},
        {"CONFIG_MD5", cfg->md5, sizeof(cfg->md5)},
    };
    for (size_t i = 0; i < sizeof(map)/sizeof(map[0]); i++) {
        if (!strcmp(map[i].k, key)) {
            size_t n = value_len < map[i].n - 1 ? value_len : map[i].n - 1;
            memcpy(map[i].p, value, n);
            map[i].p[n] = '\0';
            return;
        }
    }
    if (!strcmp(key, "COLLECT_INTERVAL")) cfg->collect_interval = parse_int(value, cfg->collect_interval);
    else if (!strcmp(key, "REPORT_INTERVAL")) cfg->report_interval = parse_int(value, cfg->report_interval);
    else if (!strcmp(key, "RESET_DAY")) cfg->reset_day = parse_int(value, cfg->reset_day);
    else if (!strcmp(key, "AUTO_UPDATE")) cfg->auto_update = !strcmp(value, "1");
}

static void cfg_kv_cb(const char *k, const char *v, void *ctx) { cfg_str((cfg_t *)ctx, k, v, strlen(v)); }

static int read_config(const char *path, cfg_t *cfg) {
    config_defaults(cfg);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fclose(f);
    parse_kv_file(path, cfg_kv_cb, cfg);
    normalize_config(cfg);
    return 0;
}

static void write_kv(FILE *f, const char *k, const char *v) {
    fprintf(f, "%s=\"", k);
    for (const char *p = v; *p; p++) {
        if (*p == '"' || *p == '\\') fputc('\\', f);
        fputc(*p, f);
    }
    fprintf(f, "\"\n");
}

static void mkdir_p(const char *path);

static int write_config(const char *path, const cfg_t *cfg) {
    char dir[512];
    xstrlcpy(dir, path, sizeof(dir));
    char *slash = strrchr(dir, '/');
    if (slash) *slash = '\0';
    if (*dir) mkdir_p(dir);
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    char num[32];
#define WKV(k, v) write_kv(f, k, v)
    WKV("SERVER_ID", cfg->server_id);
    WKV("SECRET", cfg->secret);
    WKV("WORKER_URL", cfg->worker_url);
    WKV("NAME", cfg->name);
    snprintf(num, sizeof(num), "%d", cfg->collect_interval); WKV("COLLECT_INTERVAL", num);
    snprintf(num, sizeof(num), "%d", cfg->report_interval); WKV("REPORT_INTERVAL", num);
    WKV("CT_NODE", cfg->ct); WKV("CU_NODE", cfg->cu); WKV("CM_NODE", cfg->cm); WKV("BD_NODE", cfg->bd);
    for (int i = 0; i < MAX_NODES; i++) {
        char key[16];
        snprintf(key, sizeof(key), "NODE_%d", i + 1);
        WKV(key, cfg->node[i]);
    }
    WKV("INTERFACE", cfg->iface);
    snprintf(num, sizeof(num), "%d", cfg->reset_day); WKV("RESET_DAY", num);
    WKV("CONNECTION_MODE", cfg->mode); WKV("PING_MODE", cfg->ping_mode); WKV("UA", cfg->ua);
    WKV("AUTO_UPDATE", cfg->auto_update ? "1" : "0");
    WKV("UPDATE_PROXY", cfg->update_proxy);
    WKV("CONFIG_MD5", cfg->md5);
#undef WKV
    fclose(f);
    chmod(tmp, 0600);
    if (rename(tmp, path) != 0) return -1;
    return 0;
}

static void mkdir_p(const char *path) {
    char tmp[512];
    xstrlcpy(tmp, path, sizeof(tmp));
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

static void mkdir_parent(const char *path) {
    char dir[512];
    xstrlcpy(dir, path, sizeof(dir));
    char *slash = strrchr(dir, '/');
    if (!slash) return;
    if (slash == dir) dir[1] = '\0';
    else *slash = '\0';
    if (*dir) mkdir_p(dir);
}

static void build_paths(paths_t *p, const char *instance, const char *config_override) {
    memset(p, 0, sizeof(*p));
    const char *base = instance && *instance ? instance : "cf-probe";
    xstrlcpy(p->service, base, sizeof(p->service));
    const char *home = getenv("HOME");
    if (geteuid() == 0) {
        snprintf(p->config_dir, sizeof(p->config_dir), "/etc/config/%s", p->service);
        snprintf(p->binary_file, sizeof(p->binary_file), "/usr/local/bin/%s", p->service);
        snprintf(p->service_file, sizeof(p->service_file), "/etc/systemd/system/%s.service", p->service);
    } else {
        snprintf(p->config_dir, sizeof(p->config_dir), "%s/.%s", home ? home : ".", p->service);
        snprintf(p->binary_file, sizeof(p->binary_file), "%s/bin/cf-probe", p->config_dir);
        snprintf(p->service_file, sizeof(p->service_file), "%s/.config/systemd/user/%s.service", home ? home : ".", p->service);
    }
    snprintf(p->lock_file, sizeof(p->lock_file), "/tmp/%s.lock", p->service);
    if (config_override && *config_override) {
        xstrlcpy(p->config_file, config_override, sizeof(p->config_file));
        char dir[512];
        xstrlcpy(dir, config_override, sizeof(dir));
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = '\0';
            xstrlcpy(p->config_dir, dir, sizeof(p->config_dir));
            snprintf(p->traffic_file, sizeof(p->traffic_file), "%s/traffic.dat", p->config_dir);
        } else {
            xstrlcpy(p->traffic_file, "traffic.dat", sizeof(p->traffic_file));
        }
    } else {
        snprintf(p->config_file, sizeof(p->config_file), "%s/config.conf", p->config_dir);
        snprintf(p->traffic_file, sizeof(p->traffic_file), "%s/traffic.dat", p->config_dir);
    }
}

static int acquire_lock(paths_t *p) {
    int fd = open(p->lock_file, O_CREAT | O_RDWR, 0666);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    ftruncate(fd, 0);
    char info[512];
    snprintf(info, sizeof(info), "pid=%d\nuid=%d\nconfig=%s\n", getpid(), getuid(), p->config_file);
    write(fd, info, strlen(info));
    return fd;
}

static void read_meminfo(uint64_t *total, uint64_t *used, uint64_t *swap_total, uint64_t *swap_used) {
    uint64_t t = 0, avail = 0, freeb = 0, buffers = 0, cached = 0, st = 0, sf = 0;
    FILE *f = fopen("/proc/meminfo", "rb");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            char *colon = strchr(line, ':');
            if (!colon) continue;
            *colon = '\0';
            char *k = xtrim(line);
            uint64_t v = parse_u64_prefix(xtrim(colon + 1), 0);
            if (!strcmp(k, "MemTotal")) t = v;
            else if (!strcmp(k, "MemAvailable")) avail = v;
            else if (!strcmp(k, "MemFree")) freeb = v;
            else if (!strcmp(k, "Buffers")) buffers = v;
            else if (!strcmp(k, "Cached")) cached = v;
            else if (!strcmp(k, "SwapTotal")) st = v;
            else if (!strcmp(k, "SwapFree")) sf = v;
        }
        fclose(f);
    }
    if (!avail) avail = freeb + buffers + cached;
    *total = t / 1024;
    *used = t >= avail ? (t - avail) / 1024 : 0;
    *swap_total = st / 1024;
    *swap_used = st >= sf ? (st - sf) / 1024 : 0;
}

static int excluded_iface(const char *name) {
    static const char *prefixes[] = {
        "br", "cni", "docker", "podman", "flannel", "lo", "veth", "virbr", "vmbr", "tap", "fwbr", "fwpr",
        "tailscale", "tun", "wg", "wireguard", "ipsec", "gre", "gretap", "ipip", "sit", "ip6tnl", "zerotier", NULL
    };
    for (int i = 0; prefixes[i]; i++) if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0) return 1;
    return 0;
}

static int include_iface(const char *name, const char *wanted) {
    if (excluded_iface(name)) return 0;
    if (!wanted || !*wanted) return 1;
    char copy[512];
    xstrlcpy(copy, wanted, sizeof(copy));
    for (char *p = strtok(copy, ","); p; p = strtok(NULL, ",")) {
        char *pat = xtrim(p);
        if (!*pat) continue;
        if (!strcmp(pat, name) || fnmatch(pat, name, 0) == 0) return 1;
    }
    return 0;
}

static int read_net_bytes(const char *wanted, uint64_t *rx, uint64_t *tx) {
    FILE *f = fopen("/proc/net/dev", "rb");
    if (!f) return -1;
    char line[512];
    uint64_t r = 0, t = 0;
    int matched = 0, bad = 0;
    while (fgets(line, sizeof(line), f)) {
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *name = xtrim(line);
        if (!include_iface(name, wanted)) continue;
        char *fields[16] = {0};
        int n = 0;
        char *p = xtrim(colon + 1);
        while (*p && n < 16) {
            fields[n++] = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            if (!*p) break;
            while (isspace((unsigned char)*p)) p++;
        }
        if (n < 16) { bad = 1; continue; }
        r += parse_u64_prefix(fields[0], 0);
        t += parse_u64_prefix(fields[8], 0);
        matched++;
    }
    fclose(f);
    if (bad || !matched) return -1;
    *rx = r; *tx = t;
    return 0;
}

static void read_cpu_times(uint64_t *total, uint64_t *idle) {
    *total = *idle = 0;
    FILE *f = fopen("/proc/stat", "rb");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "cpu ", 4) != 0) continue;
        char *p = line + 4;
        uint64_t vals[10] = {0};
        int n = 0;
        while (*p && n < 10) {
            vals[n++] = parse_u64_prefix(p, 0);
            char *sp = strchr(p, ' ');
            if (!sp) break;
            p = sp + 1;
        }
        for (int i = 0; i < n && i < 8; i++) *total += vals[i];
        *idle = vals[3] + vals[4];
        break;
    }
    fclose(f);
}

static void sample_cpu(agent_t *a) {
    uint64_t total, idle;
    read_cpu_times(&total, &idle);
    if (!a->prev_cpu_valid) {
        a->prev_cpu_total = total; a->prev_cpu_idle = idle; a->prev_cpu_valid = 1;
        xstrlcpy(a->cpu, "0.00", sizeof(a->cpu));
        return;
    }
    if (total >= a->prev_cpu_total && idle >= a->prev_cpu_idle && total > a->prev_cpu_total) {
        uint64_t dt = total - a->prev_cpu_total;
        uint64_t di = idle - a->prev_cpu_idle;
        double pct = di <= dt ? (double)(dt - di) * 100.0 / (double)dt : 0.0;
        if (pct < 0) pct = 0;
        if (pct > 100) pct = 100;
        snprintf(a->cpu, sizeof(a->cpu), "%.2f", pct);
    }
    a->prev_cpu_total = total; a->prev_cpu_idle = idle;
}

static long long boot_time_ms(void) {
    FILE *f = fopen("/proc/stat", "rb");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "btime ", 6) == 0) {
                fclose(f);
                return parse_ll_prefix(line + 6, 0) * 1000;
            }
        }
        fclose(f);
    }
    f = fopen("/proc/uptime", "rb");
    if (f) {
        double up = 0;
        fscanf(f, "%lf", &up);
        fclose(f);
        if (up > 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            return ((long long)ts.tv_sec * 1000) - (long long)(up * 1000);
        }
    }
    return 0;
}

static int count_procs(void) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        const char *p = e->d_name;
        if (!*p) continue;
        int digits = 1;
        for (; *p; p++) if (!isdigit((unsigned char)*p)) { digits = 0; break; }
        if (digits) n++;
    }
    closedir(d);
    return n;
}

static int count_conn(const char *name) {
    char path[128];
    snprintf(path, sizeof(path), "/proc/net/%s", name);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char line[512];
    int n = 0, first = 1;
    int tcp = strncmp(name, "tcp", 3) == 0;
    while (fgets(line, sizeof(line), f)) {
        if (first) { first = 0; continue; }
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        char *state = NULL;
        for (int i = 0; i < 4; i++) {
            char *start = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            if (i == 3) { char save = *p; *p = '\0'; state = start; if (save) *p = '\0'; else break; }
            while (*p && isspace((unsigned char)*p)) p++;
        }
        if (state && (!tcp || !strcmp(state, "01"))) n++;
    }
    fclose(f);
    return n;
}

static void unescape_mount_point(char *s) {
    static const char from[4][5] = { "\\040", "\\011", "\\012", "\\134" };
    static const char to[4] = { ' ', '\t', '\n', '\\' };
    for (int i = 0; i < 4; i++) {
        char *p = s;
        while ((p = strstr(p, from[i])) != NULL) {
            *p = to[i];
            memmove(p + 1, p + 4, strlen(p + 4) + 1);
        }
    }
}

static void lower_str(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    for (size_t i = 0; i < n; i++) dst[i] = (char)tolower((unsigned char)src[i]);
    dst[n] = '\0';
}

static int include_mount(const char *dev, const char *mp, const char *type, const char *opts) {
    if (!strcmp(mp, "/")) return 1;
    char mp_l[512], type_l[64], opts_l[512], dev_l[256];
    lower_str(mp_l, sizeof(mp_l), mp);
    lower_str(type_l, sizeof(type_l), type);
    lower_str(opts_l, sizeof(opts_l), opts);
    lower_str(dev_l, sizeof(dev_l), dev);
    static const char *prefixes[] = {
        "/tmp", "/var/tmp", "/dev", "/run", "/var/lib/containers", "/var/lib/docker",
        "/proc", "/sys", "/sys/fs/cgroup", "/etc/resolv.conf", "/etc/host", "/nix/store"
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (!strcmp(mp_l, prefixes[i]) || !strncmp(mp_l, prefixes[i], strlen(prefixes[i]))) return 0;
    }
    if (!strcmp(type_l, "autofs") && strncmp(dev_l, "/dev/", 5)) return 0;
    if (!strcmp(type_l, "fuseblk")) return 1;
    static const char *excluded[] = {
        "trimafs", "tmpfs", "devtmpfs", "udev", "nfs", "cifs", "smb", "vboxsf", "9p",
        "fuse", "overlay", "proc", "devpts", "sysfs", "cgroup", "mqueue", "hugetlbfs",
        "debugfs", "binfmt_misc", "securityfs"
    };
    for (size_t i = 0; i < sizeof(excluded) / sizeof(excluded[0]); i++) {
        if (!strncmp(type_l, excluded[i], strlen(excluded[i]))) return 0;
    }
    if (strstr(opts_l, "remote") || strstr(opts_l, "network")) return 0;
    if (!strncmp(dev_l, "/dev/loop", 9)) return 0;
    return 1;
}

static void dev_major_minor(uint64_t dev, unsigned int *major, unsigned int *minor) {
    uint64_t ma = (dev & 0x00000000000fff00ULL) >> 8;
    ma |= (dev & 0xfffff00000000000ULL) >> 32;
    uint64_t mi = dev & 0x00000000000000ffULL;
    mi |= (dev & 0x00000ffffff00000ULL) >> 12;
    *major = (unsigned int)ma;
    *minor = (unsigned int)mi;
}

typedef struct {
    char key[256];
    char source[256];
    uint64_t total_kb, used_kb;
    unsigned int major, minor;
    int real_device;
    int overlay_view;
} disk_entry_t;

static int distinct_disk_sources(const char *a, const char *b) {
    return !strncmp(a, "/dev/", 5) && !strncmp(b, "/dev/", 5) && strcmp(a, b);
}

static int disk_entry_preferred(const disk_entry_t *e, const disk_entry_t *old) {
    if (e->total_kb != old->total_kb) return e->total_kb > old->total_kb;
    return e->major != 0 && old->major == 0;
}

static void disk_entry_from_mount(const char *dev, const char *mp, const char *type,
                                  const struct statfs *st, disk_entry_t *e) {
    memset(e, 0, sizeof(*e));
    xstrlcpy(e->source, dev, sizeof(e->source));
    e->total_kb = (uint64_t)st->f_blocks * (uint64_t)st->f_bsize / 1024;
    e->used_kb = ((uint64_t)st->f_blocks - (uint64_t)st->f_bfree) * (uint64_t)st->f_bsize / 1024;
    e->overlay_view = !strncmp(type, "overlay", 7);
    char pool[256] = "";
    if (!strcasecmp(type, "zfs")) {
        xstrlcpy(pool, dev, sizeof(pool));
        char *slash = strchr(pool, '/');
        if (slash) *slash = '\0';
    }
    struct stat dst;
    if (!strncmp(dev, "/dev/", 5) && stat(dev, &dst) == 0 && dst.st_rdev != 0) {
        dev_major_minor((uint64_t)dst.st_rdev, &e->major, &e->minor);
        e->real_device = 1;
    } else if (stat(mp, &dst) == 0 && dst.st_dev != 0) {
        dev_major_minor((uint64_t)dst.st_dev, &e->major, &e->minor);
        e->real_device = 1;
    }
    if (!strcasecmp(type, "zfs") && *pool) snprintf(e->key, sizeof(e->key), "zfs:%.240s", pool);
    else if (st->f_fsid.__val[0] || st->f_fsid.__val[1])
        snprintf(e->key, sizeof(e->key), "fsid:%lld:%lld", (long long)st->f_fsid.__val[0], (long long)st->f_fsid.__val[1]);
    else xstrlcpy(e->key, *pool ? pool : dev, sizeof(e->key));
}

static int disk_id_cmp(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

static void collect_disk_usage(basic_t *b) {
    disk_entry_t entries[MAX_MOUNT_ENTRIES];
    int count = 0;
    FILE *f = fopen("/proc/mounts", "rb");
    if (f) {
        char line[2048];
        while (fgets(line, sizeof(line), f)) {
            char dev[256] = "", mp[512] = "", type[64] = "", opts[512] = "";
            if (sscanf(line, "%255s %511s %63s %511s", dev, mp, type, opts) < 3) continue;
            unescape_mount_point(dev);
            unescape_mount_point(mp);
            if (!include_mount(dev, mp, type, opts)) continue;
            struct statfs st;
            if (statfs(mp, &st) != 0 || st.f_bsize <= 0 || st.f_blocks < st.f_bfree) continue;
            disk_entry_t e;
            disk_entry_from_mount(dev, mp, type, &st, &e);
            int idx = -1;
            for (int i = 0; i < count; i++) if (!strcmp(entries[i].key, e.key)) { idx = i; break; }
            if (idx >= 0 && distinct_disk_sources(e.source, entries[idx].source)) {
                xstrlcpy(e.key, e.source, sizeof(e.key));
                idx = -1;
                for (int i = 0; i < count; i++) if (!strcmp(entries[i].key, e.key)) { idx = i; break; }
            }
            if (idx >= 0) {
                if (disk_entry_preferred(&e, &entries[idx])) entries[idx] = e;
            } else if (count < MAX_MOUNT_ENTRIES) entries[count++] = e;
        }
        fclose(f);
    }
    uint64_t total_kb = 0, used_kb = 0;
    char ids[MAX_MOUNT_ENTRIES][32];
    int nid = 0;
    for (int i = 0; i < count; i++) {
        disk_entry_t *e = &entries[i];
        if (e->overlay_view && e->real_device && e->major != 0) {
            int duplicate = 0;
            for (int j = 0; j < count; j++) {
                disk_entry_t *r = &entries[j];
                if (!r->overlay_view && r->real_device && r->major != 0 &&
                    r->total_kb == e->total_kb && r->used_kb == e->used_kb) { duplicate = 1; break; }
            }
            if (duplicate) continue;
        }
        total_kb += e->total_kb;
        used_kb += e->used_kb;
        if (e->real_device && nid < MAX_MOUNT_ENTRIES && b->disk_device_count < MAX_DISK_DEVICES) {
            char id[32];
            snprintf(id, sizeof(id), "%u:%u", e->major, e->minor);
            int seen = 0;
            for (int j = 0; j < nid; j++) if (!strcmp(ids[j], id)) { seen = 1; break; }
            if (!seen) {
                xstrlcpy(ids[nid++], id, sizeof(ids[0]));
                b->disk_major[b->disk_device_count] = e->major;
                b->disk_minor[b->disk_device_count] = e->minor;
                b->disk_device_count++;
            }
        }
    }
    qsort(ids, (size_t)nid, sizeof(ids[0]), disk_id_cmp);
    b->disk_fingerprint[0] = '\0';
    size_t fp = 0;
    for (int i = 0; i < nid; i++) {
        int n = snprintf(b->disk_fingerprint + fp, sizeof(b->disk_fingerprint) - fp, "%s%s", i ? "," : "", ids[i]);
        if (n < 0 || (size_t)n >= sizeof(b->disk_fingerprint) - fp) break;
        fp += (size_t)n;
    }
    b->disk_total = total_kb / 1024;
    b->disk_used = used_kb / 1024;
}

static void collect_basic(basic_t *b) {
    memset(b, 0, sizeof(*b));
    read_meminfo(&b->mem_total, &b->mem_used, &b->swap_total, &b->swap_used);
    b->boot_time_ms = boot_time_ms();

    FILE *f = fopen("/proc/loadavg", "rb");
    if (f) {
        float a = 0, c = 0, d = 0;
        fscanf(f, "%f %f %f", &a, &c, &d);
        fclose(f);
        snprintf(b->loadavg, sizeof(b->loadavg), "%.2f %.2f %.2f", a, c, d);
    } else xstrlcpy(b->loadavg, "0 0 0", sizeof(b->loadavg));

    f = fopen("/etc/os-release", "rb");
    if (f) {
        char line[512];
        char pretty[160] = "", id[160] = "";
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
                xstrlcpy(pretty, xtrim(line + 12), sizeof(pretty));
                if (pretty[0] == '"') {
                    size_t l = strlen(pretty);
                    if (l > 1 && pretty[l-1] == '"') pretty[l-1] = '\0';
                    memmove(pretty, pretty + 1, strlen(pretty));
                }
            } else if (strncmp(line, "ID=", 3) == 0) xstrlcpy(id, xtrim(line + 3), sizeof(id));
        }
        fclose(f);
        xstrlcpy(b->os, *pretty ? pretty : (*id ? id : "Linux"), sizeof(b->os));
    } else xstrlcpy(b->os, "Linux", sizeof(b->os));

    struct utsname ut;
    if (uname(&ut) == 0) {
        xstrlcpy(b->kernel, ut.release, sizeof(b->kernel));
#if defined(__x86_64__)
        xstrlcpy(b->arch, "amd64", sizeof(b->arch));
#elif defined(__aarch64__)
        xstrlcpy(b->arch, "arm64", sizeof(b->arch));
#elif defined(__arm__)
        xstrlcpy(b->arch, "arm", sizeof(b->arch));
#else
        xstrlcpy(b->arch, ut.machine, sizeof(b->arch));
#endif
    }
    f = fopen("/proc/cpuinfo", "rb");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "model name", 10) == 0 || strncmp(line, "Hardware", 8) == 0 || strncmp(line, "Processor", 9) == 0) {
                char *colon = strchr(line, ':');
                if (colon) xstrlcpy(b->cpu_info, xtrim(colon + 1), sizeof(b->cpu_info));
                if (*b->cpu_info) break;
            }
        }
        fclose(f);
    }
    if (!*b->cpu_info) xstrlcpy(b->cpu_info, b->arch, sizeof(b->cpu_info));
    b->cores = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (b->cores < 1) b->cores = 1;
    b->processes = count_procs();
    b->tcp_conn = count_conn("tcp") + count_conn("tcp6");
    b->udp_conn = count_conn("udp") + count_conn("udp6");

    collect_disk_usage(b);
    collect_gpu(b->gpu_info, sizeof(b->gpu_info));
}

static void refresh_memory(basic_t *b) {
    read_meminfo(&b->mem_total, &b->mem_used, &b->swap_total, &b->swap_used);
}

typedef struct {
    uint64_t read_bytes, write_bytes, read_ops, write_ops, read_ms, write_ms, io_ticks;
    int devices;
    char fingerprint[512];
} disk_io_t;

static int disk_target_device(const basic_t *b, unsigned int major, unsigned int minor) {
    if (!b || !b->disk_device_count) return 0;
    for (int i = 0; i < b->disk_device_count; i++)
        if (b->disk_major[i] == major && b->disk_minor[i] == minor) return 1;
    return 0;
}

static disk_io_t read_disk_io(const basic_t *b) {
    disk_io_t d;
    memset(&d, 0, sizeof(d));
    FILE *f = fopen("/proc/diskstats", "rb");
    if (!f) return d;
    char ids[MAX_DISK_DEVICES][32];
    int nid = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned int major = 0, minor = 0;
        char name[64] = "";
        unsigned long long v[14] = {0};
        int n = sscanf(line, "%u %u %63s %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                       &major, &minor, name, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7],
                       &v[8], &v[9], &v[10], &v[11], &v[12], &v[13]);
        if (n < 14 || !disk_target_device(b, major, minor)) continue;
        char id[32];
        snprintf(id, sizeof(id), "%u:%u", major, minor);
        int seen = 0;
        for (int i = 0; i < nid; i++) if (!strcmp(ids[i], id)) { seen = 1; break; }
        if (!seen && nid < MAX_DISK_DEVICES) xstrlcpy(ids[nid++], id, sizeof(ids[0]));
        d.read_bytes += v[2] * 512;
        d.write_bytes += v[6] * 512;
        d.read_ops += v[0];
        d.write_ops += v[4];
        d.read_ms += v[3];
        d.write_ms += v[7];
        d.io_ticks += v[9];
    }
    fclose(f);
    qsort(ids, (size_t)nid, sizeof(ids[0]), disk_id_cmp);
    size_t pos = 0;
    for (int i = 0; i < nid; i++) {
        int n = snprintf(d.fingerprint + pos, sizeof(d.fingerprint) - pos, "%s%s", i ? "," : "", ids[i]);
        if (n < 0 || (size_t)n >= sizeof(d.fingerprint) - pos) break;
        pos += (size_t)n;
    }
    d.devices = nid;
    return d;
}

static void store_disk_baseline(agent_t *a, long long now, const disk_io_t *d) {
    a->prev_disk_ms = now;
    a->prev_disk_read = d->read_bytes;
    a->prev_disk_write = d->write_bytes;
    a->prev_disk_read_ops = d->read_ops;
    a->prev_disk_write_ops = d->write_ops;
    a->prev_disk_read_time = d->read_ms;
    a->prev_disk_write_time = d->write_ms;
    a->prev_disk_io_ticks = d->io_ticks;
    xstrlcpy(a->prev_disk_fingerprint, d->fingerprint, sizeof(a->prev_disk_fingerprint));
    a->prev_disk_valid = 1;
}

static void update_disk_io(agent_t *a, long long now) {
    disk_io_t d = read_disk_io(&a->basic);
    if (!a->prev_disk_valid || a->prev_disk_ms == 0) {
        store_disk_baseline(a, now, &d);
        return;
    }
    double sec = (double)(now - a->prev_disk_ms) / 1000.0;
    int fingerprint_changed = *a->prev_disk_fingerprint && *d.fingerprint &&
                              strcmp(a->prev_disk_fingerprint, d.fingerprint) != 0;
    if (sec <= 0 || fingerprint_changed || !d.devices) {
        a->metrics.disk_read_bps = a->metrics.disk_write_bps = 0;
        a->metrics.disk_read_iops = a->metrics.disk_write_iops = 0;
        a->metrics.disk_await = a->metrics.disk_util = 0;
        store_disk_baseline(a, now, &d);
        return;
    }
    uint64_t rb = d.read_bytes >= a->prev_disk_read ? d.read_bytes - a->prev_disk_read : 0;
    uint64_t wb = d.write_bytes >= a->prev_disk_write ? d.write_bytes - a->prev_disk_write : 0;
    uint64_t ro = d.read_ops >= a->prev_disk_read_ops ? d.read_ops - a->prev_disk_read_ops : 0;
    uint64_t wo = d.write_ops >= a->prev_disk_write_ops ? d.write_ops - a->prev_disk_write_ops : 0;
    uint64_t rt = d.read_ms >= a->prev_disk_read_time ? d.read_ms - a->prev_disk_read_time : 0;
    uint64_t wt = d.write_ms >= a->prev_disk_write_time ? d.write_ms - a->prev_disk_write_time : 0;
    uint64_t it = d.io_ticks >= a->prev_disk_io_ticks ? d.io_ticks - a->prev_disk_io_ticks : 0;
    a->metrics.disk_read_bps = (double)rb / sec;
    a->metrics.disk_write_bps = (double)wb / sec;
    a->metrics.disk_read_iops = (double)ro / sec;
    a->metrics.disk_write_iops = (double)wo / sec;
    a->metrics.disk_await = (ro + wo) ? (double)(rt + wt) / (double)(ro + wo) : 0.0;
    a->metrics.disk_util = (double)it / sec / 10.0 / (double)d.devices;
    if (a->metrics.disk_util > 100) a->metrics.disk_util = 100;
    store_disk_baseline(a, now, &d);
}

typedef struct {
    uint64_t rx_prev, tx_prev, rx_period, tx_period, last_check, period_start;
    char iface[257];
} traffic_t;

static void read_traffic(const char *path, traffic_t *st) {
    memset(st, 0, sizeof(*st));
    FILE *f = fopen(path, "rb");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = xtrim(line);
        char *v = xtrim(eq + 1);
        if (!strcmp(k, "RX_PREV")) st->rx_prev = parse_u64(v, 0);
        else if (!strcmp(k, "TX_PREV")) st->tx_prev = parse_u64(v, 0);
        else if (!strcmp(k, "RX_PERIOD")) st->rx_period = parse_u64(v, 0);
        else if (!strcmp(k, "TX_PERIOD")) st->tx_period = parse_u64(v, 0);
        else if (!strcmp(k, "LAST_CHECK")) st->last_check = parse_u64(v, 0);
        else if (!strcmp(k, "PERIOD_START")) st->period_start = parse_u64(v, 0);
        else if (!strcmp(k, "INTERFACE")) xstrlcpy(st->iface, v, sizeof(st->iface));
    }
    fclose(f);
}

static void write_traffic(const char *path, const traffic_t *st) {
    char dir[512];
    xstrlcpy(dir, path, sizeof(dir));
    char *slash = strrchr(dir, '/');
    if (slash) *slash = '\0';
    if (*dir) mkdir_p(dir);
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) return;
    fprintf(f, "RX_PREV=%" PRIu64 "\nTX_PREV=%" PRIu64 "\nRX_PERIOD=%" PRIu64 "\nTX_PERIOD=%" PRIu64 "\nLAST_CHECK=%" PRIu64 "\nPERIOD_START=%" PRIu64 "\nINTERFACE=%s\n",
            st->rx_prev, st->tx_prev, st->rx_period, st->tx_period, st->last_check, st->period_start, st->iface);
    fclose(f);
    chmod(tmp, 0600);
    rename(tmp, path);
}

static time_t period_start_ts(time_t t, int reset_day) {
    if (reset_day == 0) return 0;
    struct tm tm;
    localtime_r(&t, &tm);
    if (reset_day < 1 || reset_day > 31) return t;
    struct tm reset = tm;
    reset.tm_mday = reset_day;
    reset.tm_hour = reset.tm_min = reset.tm_sec = 0;
    time_t this_month = mktime(&reset);
    if (t >= this_month) return this_month;
    reset.tm_mon -= 1;
    if (reset.tm_mon < 0) { reset.tm_mon = 11; reset.tm_year -= 1; }
    return mktime(&reset);
}

static void calc_monthly(agent_t *a, uint64_t rx, uint64_t tx) {
    traffic_t st;
    read_traffic(a->paths.traffic_file, &st);
    if (strcmp(st.iface, a->cfg.iface) != 0) memset(&st, 0, sizeof(st));
    time_t now = time(NULL);
    time_t period = period_start_ts(now, a->cfg.reset_day);
    if (!st.last_check) {
        st.rx_prev = rx; st.tx_prev = tx; st.last_check = (uint64_t)now;
        st.period_start = (uint64_t)period; xstrlcpy(st.iface, a->cfg.iface, sizeof(st.iface));
        a->monthly_rx = st.rx_period; a->monthly_tx = st.tx_period;
        write_traffic(a->paths.traffic_file, &st);
        return;
    }
    uint64_t drx = rx >= st.rx_prev ? rx - st.rx_prev : 0;
    uint64_t dtx = tx >= st.tx_prev ? tx - st.tx_prev : 0;
    if (period && st.period_start && period != (time_t)st.period_start) {
        st.rx_period = drx; st.tx_period = dtx;
    } else {
        st.rx_period += drx; st.tx_period += dtx;
    }
    st.rx_prev = rx; st.tx_prev = tx; st.last_check = (uint64_t)now;
    st.period_start = (uint64_t)period; xstrlcpy(st.iface, a->cfg.iface, sizeof(st.iface));
    a->monthly_rx = st.rx_period; a->monthly_tx = st.tx_period;
    write_traffic(a->paths.traffic_file, &st);
}

static void load_monthly_totals(agent_t *a) {
    traffic_t st;
    read_traffic(a->paths.traffic_file, &st);
    if (!st.last_check || strcmp(st.iface, a->cfg.iface)) { a->monthly_rx = a->monthly_tx = 0; return; }
    time_t period = period_start_ts(time(NULL), a->cfg.reset_day);
    if (period && st.period_start && period != (time_t)st.period_start) { a->monthly_rx = a->monthly_tx = 0; return; }
    a->monthly_rx = st.rx_period; a->monthly_tx = st.tx_period;
}

static void apply_correction(agent_t *a, const char *rx_gb, const char *tx_gb) {
    uint64_t rx = (uint64_t)(atof(rx_gb ? rx_gb : "0") * 1024.0 * 1024.0 * 1024.0);
    uint64_t tx = (uint64_t)(atof(tx_gb ? tx_gb : "0") * 1024.0 * 1024.0 * 1024.0);
    uint64_t rxnow = 0, txnow = 0;
    if (read_net_bytes(a->cfg.iface, &rxnow, &txnow) != 0) return;
    traffic_t st;
    read_traffic(a->paths.traffic_file, &st);
    st.rx_prev = rxnow; st.tx_prev = txnow;
    st.rx_period = rx; st.tx_period = tx;
    st.last_check = (uint64_t)time(NULL);
    xstrlcpy(st.iface, a->cfg.iface, sizeof(st.iface));
    write_traffic(a->paths.traffic_file, &st);
    a->monthly_rx = rx; a->monthly_tx = tx;
}

static int split_probe_target(const char *target, char *host, size_t hostsz, int default_port, int *port) {
    if (!target || !*target) return -1;
    xstrlcpy(host, target, hostsz);
    *port = default_port;
    char *bracket = NULL;
    if (host[0] == '[') {
        bracket = strchr(host, ']');
        if (bracket) { *bracket = '\0'; char *colon = strchr(bracket + 1, ':'); if (colon) *port = atoi(colon + 1); memmove(host, host + 1, strlen(host)); }
    } else {
        char *colon = strrchr(host, ':');
        if (colon && strchr(host, ':') == colon) { *port = atoi(colon + 1); *colon = '\0'; }
    }
    if (!*host || *port < 1 || *port > 65535) return -1;
    return 0;
}

static int tcp_connect_ms(const char *target, int default_port, int timeout_ms, int *rtt) {
    char host[256];
    int port = 80;
    if (split_probe_target(target, host, sizeof(host), default_port, &port) != 0) return -1;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0) return -1;
    long long started = now_ms();
    int fd = -1;
    for (struct addrinfo *cur = res; cur; cur = cur->ai_next) {
        fd = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        if (connect(fd, cur->ai_addr, cur->ai_addrlen) == 0) break;
        if (errno != EINPROGRESS && errno != EALREADY) { close(fd); fd = -1; continue; }
        struct pollfd pfd = { fd, POLLOUT, 0 };
        int rc = poll(&pfd, 1, timeout_ms);
        if (rc <= 0) { close(fd); fd = -1; continue; }
        int err = 0; socklen_t len = sizeof(err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
        if (!err) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;
    close(fd);
    int ms = (int)(now_ms() - started);
    if (ms < 1) ms = 1;
    *rtt = ms;
    return 0;
}

#define ICMP_ECHO4_REQUEST 8
#define ICMP_ECHO4_REPLY 0
#define ICMP_ECHO6_REQUEST 128
#define ICMP_ECHO6_REPLY 129
static const unsigned char ICMP_TAG[8] = { 'c', 'f', 's', 'm', 'i', 'c', 'm', 'p' };

static long long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint16_t icmp4_checksum(const unsigned char *p, size_t n) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < n; i += 2) sum += ((uint32_t)p[i] << 8) | p[i + 1];
    if (n & 1) sum += (uint32_t)p[n - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static int icmp_echo_ms(const char *target, int timeout_ms, int *rtt) {
    char host[256];
    int port = 80;
    if (split_probe_target(target, host, sizeof(host), 80, &port) != 0) return -1;
    (void)port;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0) return -1;
    unsigned char packet[48], reply[256];
    int result = -1;
    for (struct addrinfo *cur = res; cur; cur = cur->ai_next) {
        int family = cur->ai_family;
        if (family != AF_INET && family != AF_INET6) continue;
        int proto = family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6;
        int fd = socket(family, SOCK_RAW, proto);
        int dgram = 0;
        if (fd < 0 && (errno == EACCES || errno == EPERM)) {
            fd = socket(family, SOCK_DGRAM, proto);
            dgram = 1;
        }
        if (fd < 0) {
            log_debug("ICMP socket unavailable: %s", strerror(errno));
            continue;
        }
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (family == AF_INET6) {
            int offset = 2;
            setsockopt(fd, IPPROTO_IPV6, IPV6_CHECKSUM, &offset, sizeof(offset));
        }
        memset(packet, 0, sizeof(packet));
        packet[0] = (unsigned char)(family == AF_INET ? ICMP_ECHO4_REQUEST : ICMP_ECHO6_REQUEST);
        packet[4] = 0x12;
        packet[5] = 0x34;
        packet[6] = 0x00;
        packet[7] = 0x01;
        memcpy(packet + 8, ICMP_TAG, sizeof(ICMP_TAG));
        long long sent = mono_ms();
        memcpy(packet + 16, &sent, sizeof(sent));
        if (!dgram && family == AF_INET) {
            uint16_t sum = icmp4_checksum(packet, sizeof(packet));
            packet[2] = (unsigned char)(sum >> 8);
            packet[3] = (unsigned char)(sum & 0xff);
        }
        ssize_t sent_bytes = sendto(fd, packet, sizeof(packet), 0, cur->ai_addr, cur->ai_addrlen);
        if (sent_bytes == (ssize_t)sizeof(packet)) {
            char from[128];
            socklen_t fromlen = sizeof(from);
            ssize_t n = recvfrom(fd, reply, sizeof(reply), 0, (struct sockaddr *)from, &fromlen);
            int expected = family == AF_INET ? ICMP_ECHO4_REPLY : ICMP_ECHO6_REPLY;
            if (n >= (ssize_t)(8 + sizeof(ICMP_TAG) + sizeof(sent)) &&
                reply[0] == expected && reply[1] == 0 &&
                memcmp(reply + 8, ICMP_TAG, sizeof(ICMP_TAG)) == 0 &&
                memcmp(reply + 16, packet + 16, sizeof(sent)) == 0) {
                int ms = (int)(mono_ms() - sent);
                if (ms < 1) ms = 1;
                *rtt = ms;
                result = 0;
            }
        }
        close(fd);
        if (result == 0) break;
    }
    freeaddrinfo(res);
    return result;
}

static void add_probe(probe_hist_t *h, long long now, const char *target, int rtt, int ok) {
    if (!target || !*target) { h->count = 0; h->target[0] = '\0'; return; }
    if (strcmp(h->target, target) != 0) {
        xstrlcpy(h->target, target, sizeof(h->target));
        h->count = 0;
    }
    if (h->count == MAX_PROBE_HISTORY) memmove(h->samples, h->samples + 1, sizeof(h->samples[0]) * (MAX_PROBE_HISTORY - 1));
    int i = h->count < MAX_PROBE_HISTORY ? h->count++ : MAX_PROBE_HISTORY - 1;
    h->samples[i].at = now; h->samples[i].rtt = rtt; h->samples[i].ok = ok;
}

static probe_result_t probe_snapshot(probe_hist_t *h, long long now) {
    probe_result_t r = { -1, 0, 0 };
    if (!h->count) return r;
    int vals[MAX_PROBE_HISTORY], n = 0, lost = 0;
    long long cutoff = now - 120000;
    for (int i = 0; i < h->count; i++) {
        if (!h->samples[i].ok) lost++;
        if (h->samples[i].at >= cutoff && h->samples[i].ok && h->samples[i].rtt >= 0) vals[n++] = h->samples[i].rtt;
    }
    r.loss = lost * 100 / h->count;
    if (!n) return r;
    for (int i = 0; i < n; i++) for (int j = i + 1; j < n; j++) if (vals[j] < vals[i]) { int t = vals[i]; vals[i] = vals[j]; vals[j] = t; }
    r.rtt = n % 2 ? vals[n/2] : (vals[n/2 - 1] + vals[n/2]) / 2;
    r.ok = 1;
    return r;
}

static const char *IPV4_ENDPOINTS[] = {
    "https://www.visa.cn/cdn-cgi/trace",
    "https://www.qualcomm.cn/cdn-cgi/trace",
    "https://edge-ip.html.zone/geo",
    "https://vercel-ip.html.zone/geo",
    "http://ipv4.ip.sb",
    "https://api.ipify.org?format=json",
    "https://cloudflare.com/cdn-cgi/trace"
};

static const char *IPV6_ENDPOINTS[] = {
    "https://v6.ip.zxinc.org/info.php?type=json",
    "https://api6.ipify.org?format=json",
    "https://ipv6.icanhazip.com",
    "http://api-ipv6.ip.sb/geoip",
    "https://cloudflare.com/cdn-cgi/trace"
};

static int ip4_mapped(const unsigned char *addr6) {
    for (int i = 0; i < 10; i++) if (addr6[i]) return 0;
    return addr6[10] == 0xff && addr6[11] == 0xff;
}

static int parse_ip_candidate(const char *raw, int want_v4, char *out, size_t outsz) {
    unsigned char addr[16];
    if (want_v4) {
        if (inet_pton(AF_INET, raw, addr) != 1) return 0;
        return inet_ntop(AF_INET, addr, out, outsz) != NULL;
    }
    if (inet_pton(AF_INET6, raw, addr) != 1 || ip4_mapped(addr)) return 0;
    return inet_ntop(AF_INET6, addr, out, outsz) != NULL;
}

static int extract_ip_from_body(const char *body, int want_v4, char *out, size_t outsz) {
    const char *p = body;
    while (p && *p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len >= 3 && !strncmp(p, "ip=", 3)) {
            char line[256];
            size_t n = len - 3 < sizeof(line) - 1 ? len - 3 : sizeof(line) - 1;
            memcpy(line, p + 3, n);
            line[n] = '\0';
            if (parse_ip_candidate(xtrim(line), want_v4, out, outsz)) return 1;
        }
        if (!e) break;
        p = e + 1;
    }
    const char *allowed = want_v4 ? "0123456789." : "0123456789abcdefABCDEF:";
    char token[256];
    size_t tn = 0;
    for (const char *q = body;; q++) {
        if (*q && strchr(allowed, *q) && tn < sizeof(token) - 1) { token[tn++] = *q; continue; }
        if (tn) {
            token[tn] = '\0';
            if (parse_ip_candidate(token, want_v4, out, outsz)) return 1;
            tn = 0;
        }
        if (!*q) break;
    }
    return 0;
}

static int ip_http_get(const char *url, int family, int timeout_sec, http_resp_t *resp) {
    int old = g_ip_family;
    g_ip_family = family;
    int rc = http_request(NULL, url, "GET", NULL, NULL, "curl/8.0.1", resp, timeout_sec);
    g_ip_family = old;
    return rc;
}

static int lookup_public_ip(const char *worker_url, int want_v4, char *out, size_t outsz) {
    long long deadline = mono_ms() + IP_LOOKUP_TIMEOUT_SEC * 1000;
    int family = want_v4 ? AF_INET : AF_INET6;
    http_resp_t r;
    url_t u;
    if (worker_url && *worker_url && parse_url(worker_url, &u) == 0 &&
        (!strcmp(u.scheme, "http") || !strcmp(u.scheme, "https"))) {
        char url[1024];
        snprintf(url, sizeof(url), "%s://%s/cdn-cgi/trace", u.scheme, u.hostport);
        long long started = mono_ms();
        if (ip_http_get(url, family, IP_WORKER_TIMEOUT_SEC, &r) == 200 &&
            extract_ip_from_body(r.body, want_v4, out, outsz)) return 1;
        long long used = mono_ms() - started;
        if (used >= IP_LOOKUP_TIMEOUT_SEC * 1000) return 0;
        deadline = started + IP_LOOKUP_TIMEOUT_SEC * 1000;
    }
    const char **list = want_v4 ? IPV4_ENDPOINTS : IPV6_ENDPOINTS;
    int count = want_v4 ? (int)(sizeof(IPV4_ENDPOINTS) / sizeof(IPV4_ENDPOINTS[0]))
                        : (int)(sizeof(IPV6_ENDPOINTS) / sizeof(IPV6_ENDPOINTS[0]));
    for (int i = 0; i < count; i++) {
        long long remain = deadline - mono_ms();
        if (remain <= 0) break;
        int timeout = IP_ATTEMPT_TIMEOUT_SEC;
        if (remain < (long long)timeout * 1000) timeout = (int)(remain / 1000);
        if (timeout < 1) break;
        if (ip_http_get(list[i], family, timeout, &r) == 200 &&
            extract_ip_from_body(r.body, want_v4, out, outsz)) return 1;
    }
    return 0;
}

static void network_tick(agent_t *a, long long now) {
    if (!a->last_probe_ms || now - a->last_probe_ms >= PROBE_INTERVAL_SEC * 1000) {
        const char *targets[8] = {
            a->cfg.ct, a->cfg.cu, a->cfg.cm, a->cfg.bd,
            a->cfg.node[0], a->cfg.node[1], a->cfg.node[2], a->cfg.node[3]
        };
        int icmp = strcmp(a->cfg.ping_mode, "icmp") == 0;
        for (int i = 0; i < 8; i++) {
            int rtt = -1;
            int ok = icmp
                ? icmp_echo_ms(targets[i], ICMP_TIMEOUT_MS, &rtt) == 0
                : tcp_connect_ms(targets[i], 80, TCP_PROBE_TIMEOUT_MS, &rtt) == 0;
            add_probe(&a->probes.hist[i], now, targets[i], rtt, ok);
            a->probes.result[i] = probe_snapshot(&a->probes.hist[i], now);
        }
        a->last_probe_ms = now;
    }
    if (!a->last_ip_ms || now - a->last_ip_ms >= IP_INTERVAL_SEC * 1000) {
        char ip[64];
        if (lookup_public_ip(a->cfg.worker_url, 1, ip, sizeof(ip)))
            xstrlcpy(a->probes.ipv4, ip, sizeof(a->probes.ipv4));
        if (lookup_public_ip(a->cfg.worker_url, 0, ip, sizeof(ip)))
            xstrlcpy(a->probes.ipv6, ip, sizeof(a->probes.ipv6));
        a->last_ip_ms = now;
    }
}

static void u64str(char *dst, size_t n, uint64_t v) { snprintf(dst, n, "%" PRIu64, v); }

static const char *node_target(const cfg_t *cfg, int idx) {
    if (idx == 0) return cfg->ct;
    if (idx == 1) return cfg->cu;
    if (idx == 2) return cfg->cm;
    if (idx == 3) return cfg->bd;
    return cfg->node[idx - 4];
}

static void probe_json(buf_t *b, const cfg_t *cfg, const probe_state_t *p, int idx, int loss) {
    char key[32];
    snprintf(key, sizeof(key), "%s_%s", loss ? "loss" : "ping",
             idx == 0 ? "ct" : idx == 1 ? "cu" : idx == 2 ? "cm" : idx == 3 ? "bd" :
             idx == 4 ? "node_1" : idx == 5 ? "node_2" : idx == 6 ? "node_3" : "node_4");
    buf_add(b, "\"%s\":", key);
    const char *target = node_target(cfg, idx);
    if (!target || !*target) { buf_add(b, "false"); return; }
    probe_result_t r = p->result[idx];
    if (!loss && (!r.ok || r.rtt < 0)) { buf_add(b, "\"null\""); return; }
    if (loss && r.loss < 0) { buf_add(b, "\"100\""); return; }
    buf_add(b, "\"%d\"", loss ? r.loss : r.rtt);
}

static long long sat_add_ll(long long a, long long b) {
    if (b > 0 && a > LLONG_MAX - b) return LLONG_MAX;
    if (b < 0 && a < LLONG_MIN - b) return LLONG_MIN;
    return a + b;
}

static long long sat_sub_ll(long long a, long long b) {
    if (b < 0 && a > LLONG_MAX + b) return LLONG_MAX;
    if (b > 0 && a < LLONG_MIN + b) return LLONG_MIN;
    return a - b;
}

static int clock_timestamp(const agent_t *a, long long at_mono, long long at_wall, long long *out) {
    (void)at_wall;
    if (!a->clock.valid) return 0;
    long long delta = sat_sub_ll(at_mono, a->clock.anchor_mono_ms);
    if (delta > 24LL * 3600 * 1000 || delta < -24LL * 3600 * 1000) return 0;
    *out = sat_add_ll(a->clock.accurate_at_anchor_ms, delta);
    return 1;
}

static long long clock_correct_local(const agent_t *a, long long local_ts, long long at_mono, long long at_wall) {
    long long accurate;
    if (!clock_timestamp(a, at_mono, at_wall, &accurate)) return local_ts;
    return sat_add_ll(local_ts, sat_sub_ll(accurate, at_wall));
}

static void append_metrics_json(buf_t *b, const agent_t *a, const metric_t *m, long long mono, long long wall) {
    json_str_field(b, "cpu", m->cpu); buf_add(b, ",");
    json_str_field(b, "ram_total", m->ram_total); buf_add(b, ",");
    json_str_field(b, "ram_used", m->ram_used); buf_add(b, ",");
    json_str_field(b, "swap_total", m->swap_total); buf_add(b, ",");
    json_str_field(b, "swap_used", m->swap_used); buf_add(b, ",");
    json_str_field(b, "disk_total", m->disk_total); buf_add(b, ",");
    json_str_field(b, "disk_used", m->disk_used); buf_add(b, ",");
    buf_add(b, "\"disk\":{\"read_bps\":%.2f,\"write_bps\":%.2f,\"read_iops\":%.2f,\"write_iops\":%.2f,\"await_ms\":%.2f,\"util\":%.2f},",
            m->disk_read_bps, m->disk_write_bps, m->disk_read_iops, m->disk_write_iops, m->disk_await, m->disk_util);
    json_str_field(b, "load_avg", m->loadavg); buf_add(b, ",");
    long long boot = parse_ll(m->boot_time, 0);
    if (boot > 0) {
        char corrected[32];
        snprintf(corrected, sizeof(corrected), "%lld", clock_correct_local(a, boot, mono, wall));
        json_str_field(b, "boot_time", corrected);
    } else json_str_field(b, "boot_time", m->boot_time);
    buf_add(b, ",");
    json_str_field(b, "net_rx", m->net_rx); buf_add(b, ",");
    json_str_field(b, "net_tx", m->net_tx); buf_add(b, ",");
    json_str_field(b, "net_rx_monthly", m->net_rx_monthly); buf_add(b, ",");
    json_str_field(b, "net_tx_monthly", m->net_tx_monthly); buf_add(b, ",");
    json_str_field(b, "net_in_speed", m->net_in_speed); buf_add(b, ",");
    json_str_field(b, "net_out_speed", m->net_out_speed); buf_add(b, ",");
    json_str_field(b, "os", a->basic.os); buf_add(b, ",");
    json_str_field(b, "arch", a->basic.arch); buf_add(b, ",");
    json_str_field(b, "kernel_version", a->basic.kernel); buf_add(b, ",");
    json_str_field(b, "cpu_info", a->basic.cpu_info); buf_add(b, ",");
    char cores[32];
    snprintf(cores, sizeof(cores), "%d", a->basic.cores);
    json_str_field(b, "cpu_cores", cores); buf_add(b, ",");
    if (*a->basic.gpu_info) buf_add(b, "\"gpu_info\":%s,", a->basic.gpu_info);
    else buf_add(b, "\"gpu_info\":null,");
    json_str_field(b, "processes", m->processes); buf_add(b, ",");
    json_str_field(b, "tcp_conn", m->tcp_conn); buf_add(b, ",");
    json_str_field(b, "udp_conn", m->udp_conn); buf_add(b, ",");
    json_str_field(b, "ip_v4", *a->probes.ipv4 ? a->probes.ipv4 : "0"); buf_add(b, ",");
    json_str_field(b, "ip_v6", *a->probes.ipv6 ? a->probes.ipv6 : "0");
    for (int i = 0; i < 8; i++) { buf_add(b, ","); probe_json(b, &a->cfg, &a->probes, i, 0); }
    for (int i = 0; i < 8; i++) { buf_add(b, ","); probe_json(b, &a->cfg, &a->probes, i, 1); }
}

static void refresh_metrics(agent_t *a, long long now, int full) {
    metric_t *m = &a->metrics;
    uint64_t rx = 0, tx = 0;
    int net_ok = read_net_bytes(a->cfg.iface, &rx, &tx) == 0;
    if (!net_ok) { rx = a->prev_net_rx; tx = a->prev_net_tx; }
    uint64_t rx_speed = 0, tx_speed = 0;
    if (a->prev_net_valid && a->prev_net_ms > 0 && now > a->prev_net_ms) {
        double sec = (double)(now - a->prev_net_ms) / 1000.0;
        if (rx >= a->prev_net_rx) rx_speed = (uint64_t)((double)(rx - a->prev_net_rx) / sec);
        if (tx >= a->prev_net_tx) tx_speed = (uint64_t)((double)(tx - a->prev_net_tx) / sec);
    }
    if (net_ok || !a->prev_net_valid) {
        a->prev_net_rx = rx; a->prev_net_tx = tx; a->prev_net_ms = now; a->prev_net_valid = 1;
    }
    sample_cpu(a);
    if (full) {
        if (net_ok) calc_monthly(a, rx, tx);
        else if (!a->full_valid) load_monthly_totals(a);
        update_disk_io(a, now);
        a->full_at_ms = now;
        a->full_valid = 1;
    } else {
        refresh_memory(&a->basic);
    }
    u64str(m->ram_total, sizeof(m->ram_total), a->basic.mem_total);
    u64str(m->ram_used, sizeof(m->ram_used), a->basic.mem_used);
    u64str(m->swap_total, sizeof(m->swap_total), a->basic.swap_total);
    u64str(m->swap_used, sizeof(m->swap_used), a->basic.swap_used);
    u64str(m->disk_total, sizeof(m->disk_total), a->basic.disk_total);
    u64str(m->disk_used, sizeof(m->disk_used), a->basic.disk_used);
    xstrlcpy(m->loadavg, a->basic.loadavg, sizeof(m->loadavg));
    snprintf(m->boot_time, sizeof(m->boot_time), "%" PRId64, a->basic.boot_time_ms);
    u64str(m->net_rx, sizeof(m->net_rx), rx);
    u64str(m->net_tx, sizeof(m->net_tx), tx);
    u64str(m->net_rx_monthly, sizeof(m->net_rx_monthly), a->monthly_rx);
    u64str(m->net_tx_monthly, sizeof(m->net_tx_monthly), a->monthly_tx);
    u64str(m->net_in_speed, sizeof(m->net_in_speed), rx_speed);
    u64str(m->net_out_speed, sizeof(m->net_out_speed), tx_speed);
    u64str(m->processes, sizeof(m->processes), (uint64_t)a->basic.processes);
    u64str(m->tcp_conn, sizeof(m->tcp_conn), (uint64_t)a->basic.tcp_conn);
    u64str(m->udp_conn, sizeof(m->udp_conn), (uint64_t)a->basic.udp_conn);
    char cores[32];
    snprintf(cores, sizeof(cores), "%d", a->basic.cores);
    xstrlcpy(m->cpu, a->cpu, sizeof(m->cpu));
    (void)cores;
}

static void append_sample(agent_t *a, long long now, long long mono) {
    if (a->sample_count >= MAX_SAMPLES) {
        memmove(a->samples, a->samples + 1, sizeof(sample_t) * (MAX_SAMPLES - 1));
        a->sample_count = MAX_SAMPLES - 1;
    }
    sample_t *s = &a->samples[a->sample_count++];
    memset(s, 0, sizeof(*s));
    s->ts = now;
    s->mono = mono;
    xstrlcpy(s->cpu, a->metrics.cpu, sizeof(s->cpu));
    xstrlcpy(s->ram_total, a->metrics.ram_total, sizeof(s->ram_total));
    xstrlcpy(s->ram_used, a->metrics.ram_used, sizeof(s->ram_used));
    xstrlcpy(s->swap_total, a->metrics.swap_total, sizeof(s->swap_total));
    xstrlcpy(s->swap_used, a->metrics.swap_used, sizeof(s->swap_used));
    xstrlcpy(s->net_in_speed, a->metrics.net_in_speed, sizeof(s->net_in_speed));
    xstrlcpy(s->net_out_speed, a->metrics.net_out_speed, sizeof(s->net_out_speed));
    a->last_sample_ms = now;
}

static void append_time_json(buf_t *b, const agent_t *a, long long mono, long long wall) {
    if (!a->clock.valid || mono - a->clock.anchor_mono_ms > 24LL * 3600 * 1000) {
        buf_add(b, "\"time\":{\"local_ts\":%lld,\"accurate_ts\":null,\"offset_ms\":null,\"source\":null,\"round_trip_ms\":null,\"sample_age_ms\":null}", wall);
        return;
    }
    long long delta = sat_sub_ll(mono, a->clock.anchor_mono_ms);
    long long accurate = sat_add_ll(a->clock.accurate_at_anchor_ms, delta);
    long long offset = sat_sub_ll(accurate, wall);
    long long age = delta < 0 ? 0 : delta;
    buf_add(b, "\"time\":{\"local_ts\":%lld,\"accurate_ts\":%lld,\"offset_ms\":%lld,\"source\":\"date\",\"round_trip_ms\":%lld,\"sample_age_ms\":%lld}",
            wall, accurate, offset, a->clock.round_trip_ms, age);
}

static int should_report_config_state(agent_t *a, long long now) {
    if (!a->last_config_state_ms || strcmp(a->last_config_md5, a->cfg.md5) || now - a->last_config_state_ms >= CONFIG_STATE_INTERVAL_SEC * 1000) {
        a->last_config_state_ms = now;
        xstrlcpy(a->last_config_md5, a->cfg.md5, sizeof(a->last_config_md5));
        return 1;
    }
    return 0;
}

static void build_report_body(agent_t *a, long long now, long long mono, buf_t *out) {
    buf_init(out);
    buf_add(out, "{");
    json_str_field(out, "id", a->cfg.server_id); buf_add(out, ",");
    json_str_field(out, "secret", a->cfg.secret); buf_add(out, ",");
    append_time_json(out, a, mono, now); buf_add(out, ",");
    buf_add(out, "\"metrics\":{");
    append_metrics_json(out, a, &a->metrics, mono, now);
    buf_add(out, "},");
    buf_add(out, "\"collect_interval\":%d,\"report_interval\":%d", a->cfg.collect_interval, a->cfg.report_interval);
    if (!*a->cfg.server_id && *a->cfg.name) { buf_add(out, ","); json_str_field(out, "name", a->cfg.name); }
    if (should_report_config_state(a, now)) {
        buf_add(out, ",");
        json_str_field(out, "config_schema", CONFIG_SCHEMA);
        buf_add(out, ",");
        json_str_field(out, "config_md5", *a->cfg.md5 ? a->cfg.md5 : "none");
    }
    if (a->sample_count > 0) {
        buf_add(out, ",\"samples\":[");
        for (int i = 0; i < a->sample_count; i++) {
            sample_t *s = &a->samples[i];
            if (i) buf_add(out, ",");
            long long ts = s->ts, calibrated;
            if (clock_timestamp(a, s->mono, s->ts, &calibrated)) ts = calibrated;
            buf_add(out, "{\"ts\":%lld,\"metrics\":{", ts);
            json_str_field(out, "cpu", s->cpu); buf_add(out, ",");
            json_str_field(out, "ram_total", s->ram_total); buf_add(out, ",");
            json_str_field(out, "ram_used", s->ram_used); buf_add(out, ",");
            json_str_field(out, "swap_total", s->swap_total); buf_add(out, ",");
            json_str_field(out, "swap_used", s->swap_used); buf_add(out, ",");
            json_str_field(out, "net_in_speed", s->net_in_speed); buf_add(out, ",");
            json_str_field(out, "net_out_speed", s->net_out_speed);
            buf_add(out, "}}");
        }
        buf_add(out, "]");
    }
    buf_add(out, "}");
}

static void agent_headers(buf_t *b, const agent_t *a) {
    buf_init(b);
    buf_add(b, "Content-Type: application/json\r\n");
    buf_add(b, "X-Agent-Config-Schema: " CONFIG_SCHEMA "\r\n");
    buf_add(b, "X-Agent-Version: %s\r\n", a->version ? a->version : AGENT_VERSION);
    buf_add(b, "X-Agent-Config-Md5: %s\r\n", *a->cfg.md5 ? a->cfg.md5 : "none");
}

static void note_failure(agent_t *a, int status) {
    (void)status;
    long long now = now_ms();
    if (a->last_failure_ms && now - a->last_failure_ms > FAILURE_DECAY_SEC * 1000) a->failures = 0;
    a->last_failure_ms = now;
    a->failures++;
    if (a->failures >= FAILURE_THRESHOLD) {
        static const int steps[] = { 120, 180, 300, 420, 600 };
        int idx = a->failures - FAILURE_THRESHOLD;
        if (idx < 0) idx = 0;
        if (idx >= (int)(sizeof(steps)/sizeof(steps[0]))) idx = (int)sizeof(steps)/sizeof(steps[0]) - 1;
        a->paused_until_ms = now + (long long)steps[idx] * 1000;
        log_warn("report backoff %ds after %d failures", steps[idx], a->failures);
    }
}

static void note_success(agent_t *a) {
    a->failures = 0;
    a->paused_until_ms = 0;
    a->last_failure_ms = 0;
}

static void send_correction_confirm(agent_t *a, const char *rx, const char *tx) {
    buf_t body, headers;
    buf_init(&body);
    buf_add(&body, "{");
    json_str_field(&body, "id", a->cfg.server_id); buf_add(&body, ",");
    json_str_field(&body, "secret", a->cfg.secret); buf_add(&body, ",");
    buf_add(&body, "\"rx_correction\":%s,\"tx_correction\":%s}", rx && *rx ? rx : "0", tx && *tx ? tx : "0");
    agent_headers(&headers, a);
    http_resp_t resp;
    http_request(a, a->cfg.worker_url, "POST", body.data, headers.data, a->cfg.ua, &resp, HTTP_TIMEOUT_SEC);
}

static int valid_md5(const char *s) {
    if (!s || strlen(s) != 32) return 0;
    for (const char *p = s; *p; p++) if (!isdigit((unsigned char)*p) && (*p < 'a' || *p > 'f')) return 0;
    return 1;
}

static int query_get(const char *query, const char *key, char *out, size_t outsz, int *present) {
    if (present) *present = 0;
    const char *p = query;
    while (*p) {
        const char *end = strchr(p, '&');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        const char *eq = memchr(p, '=', len);
        size_t klen = eq ? (size_t)(eq - p) : len;
        if (klen == strlen(key) && !strncmp(p, key, klen)) {
            char raw[1024];
            size_t n = eq ? len - klen - 1 : 0;
            if (eq) { n = len - klen - 1; if (n >= sizeof(raw)) n = sizeof(raw) - 1; memcpy(raw, eq + 1, n); raw[n] = '\0'; }
            else raw[0] = '\0';
            url_decode(raw, out, outsz);
            if (present) *present = 1;
            return 1;
        }
        if (!end) break;
        p = end + 1;
    }
    return 0;
}

static int in_int_set(int v, const int *set, size_t n) {
    for (size_t i = 0; i < n; i++) if (set[i] == v) return 1;
    return 0;
}

static void reset_state_after_config(agent_t *a) {
    a->prev_net_valid = 0;
    a->prev_disk_valid = 0;
    a->full_valid = 0;
    a->monthly_rx = a->monthly_tx = 0;
    a->sample_count = 0;
    a->last_sample_ms = a->last_report_ms = a->last_post_ms = a->last_post_attempt_ms = 0;
    a->last_config_state_ms = 0;
    a->wss.dynamic_interval_ms = DEFAULT_WSS_REPORT_INTERVAL * 1000;
    a->wss.retry_at_ms = 0;
}

static int apply_remote_config(agent_t *a, const char *body, const char *md5, int allow_missing_md5) {
    if (!body || strlen(body) > 1024) return -1;
    char trimmed[1025];
    xstrlcpy(trimmed, body, sizeof(trimmed));
    char *body_trimmed = xtrim(trimmed);
    if (!*body_trimmed) return -1;
    body = body_trimmed;
    static const char *allowed[] = {
        "collect_interval", "report_interval", "wss_report_interval", "reset_day", "schema_version",
        "custom_ct", "custom_cu", "custom_cm", "custom_bd", "node_1", "node_2", "node_3", "node_4",
        "interface", "connection_mode", "ping_mode", "rx_correction", "tx_correction", "update", NULL
    };
    for (const char *p = body; *p; p++) {
        unsigned char c = (unsigned char)*p;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                 strchr("=&.,:%+-*?[]_", c);
        if (!ok) return -1;
        if (c == '%' && (!isxdigit((unsigned char)p[1]) || !isxdigit((unsigned char)p[2]))) return -1;
    }
    const char *p = body;
    while (*p) {
        const char *end = strchr(p, '&');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        const char *eq = memchr(p, '=', len);
        size_t klen = eq ? (size_t)(eq - p) : len;
        char key[64];
        if (!klen || klen >= sizeof(key)) return -1;
        memcpy(key, p, klen);
        key[klen] = '\0';
        int found = 0;
        for (int i = 0; allowed[i]; i++) if (!strcmp(allowed[i], key)) { found = 1; break; }
        if (!found) return -1;
        if (!end) break;
        p = end + 1;
    }
    char collect_s[64] = "", report_s[64] = "", wss_s[64] = "", reset_s[64] = "", schema[64] = "";
    char iface[512] = "", mode[64] = "", ping[64] = "";
    char rx[64] = "", tx[64] = "", update[64] = "";
    int has_config = 0, has_correction = 0, has_update = 0, present = 0;
#define QGET(k, dst) do { present = 0; query_get(body, k, dst, sizeof(dst), &present); has_config |= present; } while (0)
    QGET("collect_interval", collect_s);
    QGET("report_interval", report_s);
    QGET("wss_report_interval", wss_s);
    QGET("reset_day", reset_s);
    QGET("schema_version", schema);
    QGET("interface", iface);
    QGET("connection_mode", mode);
    QGET("ping_mode", ping);
#undef QGET
    present = 0; query_get(body, "rx_correction", rx, sizeof(rx), &present); has_correction |= present;
    present = 0; query_get(body, "tx_correction", tx, sizeof(tx), &present); has_correction |= present;
    present = 0; query_get(body, "update", update, sizeof(update), &present); has_update = present;
    if (!has_config && !has_correction && !has_update) return -1;
    if (*update && strcmp(update, "0") && strcmp(update, "1")) return -1;
    if (!has_config) {
        if (has_correction) {
            apply_correction(a, rx, tx);
            send_correction_confirm(a, rx, tx);
            return 0;
        }
        return 0;
    }
    if (!md5 || !valid_md5(md5)) {
        if (!allow_missing_md5) return -1;
    }
    int collect = parse_int(collect_s, -1), report = parse_int(report_s, -1);
    int wss_int = parse_int(wss_s, DEFAULT_WSS_REPORT_INTERVAL);
    int reset = parse_int(reset_s, -1);
    int allowed_collect[] = { 0, 1, 2, 5, 10 };
    int allowed_report[] = { 30, 60, 120, 180 };
    if (!in_int_set(collect, allowed_collect, sizeof(allowed_collect)/sizeof(int))) return -1;
    if (!in_int_set(report, allowed_report, sizeof(allowed_report)/sizeof(int))) return -1;
    if (wss_int < WSS_MIN_INTERVAL_SEC || wss_int > WSS_MAX_INTERVAL_SEC) return -1;
    if (reset < 0 || reset > 31) return -1;
    if (strcmp(schema, CONFIG_SCHEMA)) return -1;
    if (report < collect) return -1;
    char mode_norm[16] = "auto", ping_norm[16] = "tcp";
    xstrlcpy(mode_norm, *mode ? mode : "auto", sizeof(mode_norm));
    xstrlcpy(ping_norm, *ping ? ping : "tcp", sizeof(ping_norm));
    normalize_mode(mode_norm); normalize_ping(ping_norm);
    int effective_collect = collect;
    if (!strcmp(mode_norm, "auto") && (collect == 0 || collect > wss_int)) effective_collect = wss_int;
    int should_apply = 1;
    if (md5 && valid_md5(md5) && !strcmp(md5, a->cfg.md5)) should_apply = 0;
    if (should_apply) {
        cfg_t next = a->cfg;
        next.collect_interval = effective_collect;
        next.report_interval = report;
        next.reset_day = reset;
        query_get(body, "custom_ct", next.ct, sizeof(next.ct), &present);
        query_get(body, "custom_cu", next.cu, sizeof(next.cu), &present);
        query_get(body, "custom_cm", next.cm, sizeof(next.cm), &present);
        query_get(body, "custom_bd", next.bd, sizeof(next.bd), &present);
        for (int i = 0; i < MAX_NODES; i++) {
            char key[16];
            snprintf(key, sizeof(key), "node_%d", i + 1);
            query_get(body, key, next.node[i], sizeof(next.node[i]), &present);
        }
        xstrlcpy(next.iface, *iface ? iface : "", sizeof(next.iface));
        xstrlcpy(next.mode, mode_norm, sizeof(next.mode));
        xstrlcpy(next.ping_mode, ping_norm, sizeof(next.ping_mode));
        if (md5 && valid_md5(md5)) xstrlcpy(next.md5, md5, sizeof(next.md5));
        normalize_config(&next);
        if (write_config(a->paths.config_file, &next) != 0) return -1;
        a->cfg = next;
        reset_state_after_config(a);
        log_info("config applied md5=%s mode=%s ping=%s iface=%s", a->cfg.md5, a->cfg.mode, a->cfg.ping_mode, *a->cfg.iface ? a->cfg.iface : "auto");
    }
    if (has_correction) {
        apply_correction(a, rx, tx);
        send_correction_confirm(a, rx, tx);
    }
    return 0;
}

static void apply_auto_discovery(agent_t *a, const http_resp_t *r) {
    if (!*r->auto_discovery) return;
    char status[32], code[64] = "";
    const char *colon = strchr(r->auto_discovery, ':');
    size_t sl = colon ? (size_t)(colon - r->auto_discovery) : strlen(r->auto_discovery);
    if (sl >= sizeof(status)) sl = sizeof(status) - 1;
    memcpy(status, r->auto_discovery, sl); status[sl] = '\0';
    for (char *p = status; *p; p++) *p = (char)tolower((unsigned char)*p);
    if (colon) xstrlcpy(code, colon + 1, sizeof(code));
    if (!strcmp(status, "created")) {
        if (!*r->server_id) return;
        if (!strcmp(a->cfg.server_id, r->server_id)) return;
        xstrlcpy(a->cfg.server_id, r->server_id, sizeof(a->cfg.server_id));
        if (write_config(a->paths.config_file, &a->cfg) != 0) xstrlcpy(a->pending_id, r->server_id, sizeof(a->pending_id));
        a->discovery_just_bound = 1;
        a->last_post_attempt_ms = 0;
        log_info("auto discovery created server id=%s", a->cfg.server_id);
    } else if (!strcmp(status, "reused")) {
        a->discovery_failed = 1;
        log_warn("auto discovery aborted: duplicate server name; use install -id=ID or change -name");
    } else if (!strcmp(status, "failed")) {
        a->discovery_failed = 1;
        log_warn("auto discovery aborted: code=%s", *code ? code : "unknown");
    }
}

static void apply_remote_ua(agent_t *a, const char *raw) {
    if (!raw || !*raw || !valid_ua(raw)) return;
    if (!strcmp(a->cfg.ua, raw)) return;
    xstrlcpy(a->cfg.ua, raw, sizeof(a->cfg.ua));
    if (write_config(a->paths.config_file, &a->cfg) != 0) log_warn("failed to persist remote user agent");
    log_debug("remote user agent updated: %s", raw);
}

static void set_wss_disabled(agent_t *a, const char *reason) {
    if (a->wss.disabled) return;
    a->wss.disabled = 1;
    a->wss.pause_until_ms = 0;
    a->wss.retry_at_ms = 0;
    log_info("WSS disabled by server: %s", reason ? reason : "unknown");
}

static void clear_wss_disabled(agent_t *a, const char *reason) {
    if (!a->wss.disabled) return;
    a->wss.disabled = 0;
    a->wss.retry_at_ms = 0;
    log_info("WSS re-enabled by server: %s", reason ? reason : "active");
}

static int wss_schedule_reason_ok(const char *raw) {
    if (!raw) return 0;
    char tmp[128];
    xstrlcpy(tmp, raw, sizeof(tmp));
    char *reason = xtrim(tmp);
    for (char *p = reason; *p; p++) *p = (char)tolower((unsigned char)*p);
    return !strcmp(reason, "wss_schedule_inactive") ||
           !strcmp(reason, "wss_schedule_empty") ||
           !strcmp(reason, "wss_disabled");
}

static int wss_header_mode_ok(const char *raw) {
    if (!raw || !*raw) return 1;
    char tmp[64];
    xstrlcpy(tmp, raw, sizeof(tmp));
    char *mode = xtrim(tmp);
    for (char *p = mode; *p; p++) *p = (char)tolower((unsigned char)*p);
    return !strcmp(mode, "inactive") || !strcmp(mode, "disabled");
}

static int wss_reason_from_frame(const char *frame, char *out, size_t outsz) {
    if (json_get_str(frame, "text", out, outsz)) return 1;
    if (json_get_str(frame, "error", out, outsz)) return 1;
    return 0;
}

static int wss_schedule_reason_from_handshake(const http_resp_t *r, char *out, size_t outsz) {
    *out = '\0';
    if (!wss_header_mode_ok(r->wss_mode)) return 0;
    if (wss_schedule_reason_ok(r->wss_reason)) {
        xstrlcpy(out, r->wss_reason, outsz);
        return 1;
    }
    char *body = xtrim((char *)r->body);
    if (wss_schedule_reason_ok(body)) {
        xstrlcpy(out, body, outsz);
        return 1;
    }
    char text[128];
    if (json_get_str(r->body, "text", text, sizeof(text)) && wss_schedule_reason_ok(text)) {
        xstrlcpy(out, text, outsz);
        return 1;
    }
    if (json_get_str(r->body, "error", text, sizeof(text)) && wss_schedule_reason_ok(text)) {
        xstrlcpy(out, text, outsz);
        return 1;
    }
    return 0;
}

static void handle_wss_headers(agent_t *a, const http_resp_t *r) {
    char mode[32], reason[96];
    xstrlcpy(mode, r->wss_mode, sizeof(mode));
    xstrlcpy(reason, r->wss_reason, sizeof(reason));
    for (char *p = mode; *p; p++) *p = (char)tolower((unsigned char)*p);
    for (char *p = reason; *p; p++) *p = (char)tolower((unsigned char)*p);
    int schedule = wss_schedule_reason_ok(reason);
    if ((!strcmp(mode, "inactive") || !strcmp(mode, "disabled")) && schedule) set_wss_disabled(a, reason);
    else if (!strcmp(mode, "active") && schedule) clear_wss_disabled(a, reason);
}

static void update_clock(agent_t *a, const http_resp_t *r, long long started_mono, long long received_mono, long long received_wall) {
    long long date = parse_http_date_ms(r->date);
    if (!date) return;
    long long rt = sat_sub_ll(received_mono, started_mono);
    if (rt < 0) rt = 0;
    long long accurate = sat_add_ll(date, (rt + 1) / 2);
    if (a->clock.valid) {
        long long current;
        if (clock_timestamp(a, received_mono, received_wall, &current)) {
            long long diff = sat_sub_ll(current, accurate);
            if (diff < 0) diff = -diff;
            if (diff <= 20000) return;
        }
    }
    a->clock.valid = 1;
    a->clock.anchor_mono_ms = received_mono;
    a->clock.accurate_at_anchor_ms = accurate;
    a->clock.round_trip_ms = rt;
}

static void handle_report_response(agent_t *a, const http_resp_t *r, long long received,
                                   long long started_mono, long long received_mono) {
    apply_auto_discovery(a, r);
    if (r->status == 404 && !*r->auto_discovery && !*a->cfg.server_id) {
        a->discovery_failed = 1;
        log_warn("auto discovery not enabled on server; exiting");
        return;
    }
    if (r->status < 200 || r->status >= 300) return;
    apply_remote_ua(a, r->ua);
    handle_wss_headers(a, r);
    update_clock(a, r, started_mono, received_mono, received);
    char body_copy[HTTP_BODY_CAP];
    xstrlcpy(body_copy, r->body, sizeof(body_copy));
    char *body = xtrim(body_copy);
    if (!*body || !strcmp(body, "{}") || !strcasecmp(body, "OK")) return;
    if (*body == '{' && strstr(body, "\"") == NULL) return;
    if (apply_remote_config(a, body, r->config_md5, 0) != 0) {
        log_debug("remote config rejected: %s", body);
    }
}

static void apply_report_result(agent_t *a, int ok, int via_wss, long long now) {
    if (*a->pending_id) {
        if (write_config(a->paths.config_file, &a->cfg) == 0) a->pending_id[0] = '\0';
    }
    if (a->discovery_just_bound) {
        a->discovery_just_bound = 0;
        a->discovery_sync_pending = 1;
        a->sample_count = 0;
        return;
    }
    if (ok) {
        a->last_report_ms = now;
        a->last_post_ms = now;
        if (via_wss) a->last_report_ms = now;
        else a->last_post_ms = now;
    }
    a->sample_count = 0;
    if (a->discovery_sync_pending) {
        a->discovery_sync_pending = 0;
    }
}

static int post_attempt_allowed(agent_t *a, long long now, int report_interval) {
    if (!a->last_post_attempt_ms) return 1;
    return now - a->last_post_attempt_ms >= report_interval * 1000;
}

static int uses_wss(agent_t *a) {
    return strcmp(a->cfg.mode, "http") != 0 && *a->cfg.server_id && !a->wss.disabled;
}

static int ws_send_frame(conn_t *c, unsigned char opcode, const char *payload, size_t len) {
    if (!c || c->fd_in < 0 || len > PAYLOAD_CAP - 16) return -1;
    unsigned char header[14];
    size_t hlen = 0;
    header[hlen++] = (unsigned char)(0x80 | opcode);
    if (len < 126) header[hlen++] = (unsigned char)(0x80 | len);
    else if (len < 65536) {
        header[hlen++] = (unsigned char)(0x80 | 126);
        header[hlen++] = (unsigned char)(len >> 8);
        header[hlen++] = (unsigned char)len;
    } else {
        header[hlen++] = (unsigned char)(0x80 | 127);
        for (int i = 0; i < 8; i++) header[hlen++] = (unsigned char)(((uint64_t)len) >> (56 - i * 8));
    }
    unsigned char mask[4];
    random_bytes(mask, sizeof(mask));
    memcpy(header + hlen, mask, 4);
    hlen += 4;
    static unsigned char masked[PAYLOAD_CAP];
    for (size_t i = 0; i < len; i++) masked[i] = (unsigned char)payload[i] ^ mask[i & 3];
    if (conn_write_all(c, (const char *)header, hlen) != 0) return -1;
    if (len && conn_write_all(c, (const char *)masked, len) != 0) return -1;
    return 0;
}

static void wss_close(agent_t *a) {
    if (a->wss.connected) ws_send_frame(&a->wss.conn, 0x8, "\x03\xe8", 2);
    if (a->wss.conn.fd_out >= 0 || a->wss.conn.pid > 0) close_conn(&a->wss.conn);
    a->wss.connected = 0;
    a->wss.rxlen = 0;
    a->wss.fraglen = 0;
    a->wss.frag_opcode = 0;
    memset(&a->wss.conn, 0, sizeof(a->wss.conn));
    a->wss.conn.fd_in = a->wss.conn.fd_out = -1;
}

static const char *REMOTE_CONFIG_KEYS[] = {
    "collect_interval", "report_interval", "wss_report_interval", "reset_day", "schema_version",
    "interface", "connection_mode", "ping_mode", "custom_ct", "custom_cu", "custom_cm", "custom_bd",
    "node_1", "node_2", "node_3", "node_4", "rx_correction", "tx_correction", "update", NULL
};

static void build_config_query(const char *src, char *out, size_t outsz) {
    buf_t q;
    buf_init(&q);
    char v[512], enc[1200];
    for (int i = 0; REMOTE_CONFIG_KEYS[i]; i++) {
        if (json_get_str(src, REMOTE_CONFIG_KEYS[i], v, sizeof(v))) {
            url_encode(v, enc, sizeof(enc));
            if (q.len) buf_add(&q, "&");
            buf_add(&q, "%s=%s", REMOTE_CONFIG_KEYS[i], enc);
        }
    }
    xstrlcpy(out, q.data, outsz);
}

static int wss_config_payload(const char *obj, char *body, size_t bodysz, char *md5, size_t md5sz) {
    *body = '\0';
    *md5 = '\0';
    char headers[512];
    if (json_get_obj(obj, "headers", headers, sizeof(headers))) {
        if (!json_get_str(headers, "X-Agent-Config-Md5", md5, md5sz) &&
            !json_get_str(headers, "x-agent-config-md5", md5, md5sz)) md5[0] = '\0';
    }
    if (!json_get_str(obj, "body", body, bodysz) &&
        !json_get_str(obj, "config", body, bodysz)) body[0] = '\0';
    if (!*md5 && !json_get_str(obj, "config_md5", md5, md5sz) &&
        !json_get_str(obj, "configMd5", md5, md5sz) &&
        !json_get_str(obj, "md5", md5, md5sz)) md5[0] = '\0';
    if (!*body) build_config_query(obj, body, bodysz);
    return *body != '\0';
}

static void config_from_frame(agent_t *a, const char *frame) {
    char body[2048], md5[65];
    if (!json_get_str(frame, "body", body, sizeof(body))) {
        if (!json_get_str(frame, "config_body", body, sizeof(body))) {
            if (!json_get_str(frame, "config", body, sizeof(body))) body[0] = '\0';
        }
    }
    if (!json_get_str(frame, "config_md5", md5, sizeof(md5)) &&
        !json_get_str(frame, "configMd5", md5, sizeof(md5)) &&
        !json_get_str(frame, "md5", md5, sizeof(md5))) md5[0] = '\0';
    char headers[512];
    if (!*md5 && json_get_obj(frame, "headers", headers, sizeof(headers))) {
        if (!json_get_str(headers, "X-Agent-Config-Md5", md5, sizeof(md5)) &&
            !json_get_str(headers, "x-agent-config-md5", md5, sizeof(md5))) md5[0] = '\0';
    }
    char obj[WS_MSG_CAP];
    if (!*body && json_get_obj(frame, "payload", obj, sizeof(obj)))
        wss_config_payload(obj, body, sizeof(body), md5, sizeof(md5));
    if (!*body && json_get_obj(frame, "config", obj, sizeof(obj)))
        wss_config_payload(obj, body, sizeof(body), md5, sizeof(md5));
    if (!*body) build_config_query(frame, body, sizeof(body));
    if (!*body) return;
    long long now = now_ms();
    if (a->wss.last_config_ms && now - a->wss.last_config_ms < CONFIG_STATE_INTERVAL_SEC * 1000) return;
    a->wss.last_config_ms = now;
    if (apply_remote_config(a, body, *md5 ? md5 : NULL, 1) == 0) log_debug("WSS config applied");
}

static void wss_process_text(agent_t *a, const char *text, size_t len, int *hello_seen) {
    static char frame[WS_MSG_CAP];
    size_t n = len < sizeof(frame) - 1 ? len : sizeof(frame) - 1;
    memcpy(frame, text, n);
    frame[n] = '\0';
    char type[64] = "";
    json_get_str(frame, "type", type, sizeof(type));
    if (!strcmp(type, "hello")) {
        char proto[64] = "";
        json_get_str(frame, "protocol", proto, sizeof(proto));
        if (!strcmp(proto, "update") && hello_seen) *hello_seen = 1;
        return;
    }
    if (!strcmp(type, "ack")) {
        long long next = json_get_int(frame, "nextWssReportAfterMs", 0);
        if (next > 0) {
            if (next < 1000) next = 1000;
            if (next > 300000) next = 300000;
            a->wss.dynamic_interval_ms = next;
        }
        if (!json_get_bool(frame, "realtimeHint", 0)) note_success(a);
        char ua[128];
        if (json_get_str(frame, "ua", ua, sizeof(ua))) apply_remote_ua(a, ua);
        if (strstr(frame, "\"body\"") || strstr(frame, "\"config\"") || strstr(frame, "\"config_body\"") ||
            strstr(frame, "\"config_md5\"") || strstr(frame, "\"configMd5\"") || strstr(frame, "\"md5\"") ||
            strstr(frame, "\"payload\"") || strstr(frame, "\"headers\"")) config_from_frame(a, frame);
        return;
    }
    if (!strcmp(type, "error")) {
        long long code = json_get_int(frame, "code", 0);
        char reason[128];
        if (code == 409 && wss_reason_from_frame(frame, reason, sizeof(reason)) && wss_schedule_reason_ok(reason)) {
            set_wss_disabled(a, reason);
            return;
        }
        note_failure(a, (int)code);
        a->wss.pause_until_ms = now_ms() + WSS_PROTOCOL_PAUSE_SEC * 1000;
        log_warn("WSS server error code=%lld", code);
        return;
    }
    if (!strcmp(type, "config") || !strcmp(type, "remote_config")) {
        config_from_frame(a, frame);
        return;
    }
    log_debug("WSS frame ignored type=%s", type);
}

static int wss_read_frames(agent_t *a, int *hello_seen) {
    char tmp[8192];
    int n = conn_read_some(&a->wss.conn, tmp, sizeof(tmp), 0);
    if (n == -2) return 0;
    if (n <= 0) return n;
    if (a->wss.rxlen + (size_t)n > WS_RX_CAP) a->wss.rxlen = 0;
    memcpy(a->wss.rxbuf + a->wss.rxlen, tmp, (size_t)n);
    a->wss.rxlen += (size_t)n;
    unsigned char *buf = (unsigned char *)a->wss.rxbuf;
    size_t off = 0;
    while (a->wss.rxlen - off >= 2) {
        unsigned char b0 = buf[off], b1 = buf[off + 1];
        int fin = b0 & 0x80, opcode = b0 & 0x0f;
        int masked = b1 & 0x80;
        uint64_t plen = b1 & 0x7f;
        size_t need = 2;
        if (plen == 126) {
            if (a->wss.rxlen - off < 4) break;
            plen = ((uint64_t)buf[off+2] << 8) | buf[off+3];
            need = 4;
        } else if (plen == 127) {
            if (a->wss.rxlen - off < 10) break;
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | buf[off+2+i];
            need = 10;
        }
        unsigned char mask[4] = {0};
        if (masked) {
            if (a->wss.rxlen - off < need + 4) break;
            memcpy(mask, buf + off + need, 4);
            need += 4;
        }
        if (plen > WS_MSG_CAP) { a->wss.rxlen = 0; return -1; }
        if (a->wss.rxlen - off < need + plen) break;
        unsigned char *payload = buf + off + need;
        if (masked) for (uint64_t i = 0; i < plen; i++) payload[i] ^= mask[i & 3];
        size_t consumed = need + (size_t)plen;
        a->wss.last_frame_ms = now_ms();
        if (opcode == 0x9) {
            ws_send_frame(&a->wss.conn, 0xA, (const char *)payload, (size_t)plen);
        } else if (opcode == 0xA) {
            log_debug("WSS pong");
        } else if (opcode == 0x8) {
            int code = plen >= 2 ? (payload[0] << 8) | payload[1] : 0;
            ws_send_frame(&a->wss.conn, 0x8, (const char *)payload, (size_t)plen);
            if (code == 1008) note_failure(a, 401);
            if (code == 1013) {
                char reason[128] = "";
                if (plen > 2) {
                    size_t n = (size_t)plen - 2 < sizeof(reason) - 1 ? (size_t)plen - 2 : sizeof(reason) - 1;
                    memcpy(reason, payload + 2, n);
                    reason[n] = '\0';
                }
                if (wss_schedule_reason_ok(reason)) set_wss_disabled(a, reason);
            }
            a->wss.connected = 0;
        } else if (opcode == 0x1 || opcode == 0x2 || opcode == 0x0) {
            if (opcode != 0) {
                a->wss.fraglen = 0;
                a->wss.frag_opcode = opcode;
            }
            if (a->wss.fraglen + plen > sizeof(a->wss.frag)) a->wss.fraglen = 0;
            if (a->wss.fraglen + plen <= sizeof(a->wss.frag)) {
                memcpy(a->wss.frag + a->wss.fraglen, payload, (size_t)plen);
                a->wss.fraglen += (size_t)plen;
            }
            if (fin && a->wss.fraglen) {
                wss_process_text(a, a->wss.frag, a->wss.fraglen, hello_seen);
                a->wss.fraglen = 0;
            }
        }
        off += consumed;
    }
    if (off) {
        memmove(a->wss.rxbuf, a->wss.rxbuf + off, a->wss.rxlen - off);
        a->wss.rxlen -= off;
    }
    return 0;
}

static void wss_pump(agent_t *a) {
    if (!a->wss.connected) return;
    if (wss_read_frames(a, NULL) < 0) wss_close(a);
}

static int wss_connect(agent_t *a) {
    wss_close(a);
    char md5[33];
    xstrlcpy(md5, *a->cfg.md5 ? a->cfg.md5 : "none", sizeof(md5));
    url_t u;
    if (parse_url(a->cfg.worker_url, &u) != 0) return -1;
    if (strcmp(u.scheme, "https") == 0) xstrlcpy(u.scheme, "wss", sizeof(u.scheme));
    else if (strcmp(u.scheme, "http") == 0) xstrlcpy(u.scheme, "ws", sizeof(u.scheme));
    if (strcmp(u.scheme, "wss") && strcmp(u.scheme, "ws")) return -1;
    const char *q = strchr(u.path, '?');
    char path[1200];
    if (q) snprintf(path, sizeof(path), "%s&config_schema=" CONFIG_SCHEMA "&config_md5=%s", u.path, md5);
    else snprintf(path, sizeof(path), "%s?config_schema=" CONFIG_SCHEMA "&config_md5=%s", u.path, md5);
    xstrlcpy(u.path, path, sizeof(u.path));
    snprintf(a->wss.url, sizeof(a->wss.url), "%s://%s%s", u.scheme, u.hostport, u.path);
    if (conn_open(&a->wss.conn, &u, WSS_HANDSHAKE_TIMEOUT_SEC) != 0) return -1;

    unsigned char keybytes[16];
    random_bytes(keybytes, sizeof(keybytes));
    char key[64], accept[64];
    base64_encode(keybytes, sizeof(keybytes), key, sizeof(key));
    sha1_ctx ctx;
    sha1_init(&ctx);
    sha1_update(&ctx, key, strlen(key));
    sha1_update(&ctx, WS_GUID, strlen(WS_GUID));
    unsigned char digest[20];
    sha1_final(&ctx, digest);
    base64_encode(digest, sizeof(digest), accept, sizeof(accept));

    buf_t req;
    buf_init(&req);
    buf_add(&req, "GET %s HTTP/1.1\r\nHost: %s\r\n", u.path, u.hostport);
    buf_add(&req, "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n");
    buf_add(&req, "Sec-WebSocket-Key: %s\r\nAccept: */*\r\nUser-Agent: %s\r\n", key, *a->cfg.ua ? a->cfg.ua : "cfsm");
    buf_add(&req, "X-Agent-Config-Schema: " CONFIG_SCHEMA "\r\nX-Agent-Version: %s\r\nX-Agent-Config-Md5: %s\r\n\r\n",
            a->version ? a->version : AGENT_VERSION, md5);
    if (conn_write_all(&a->wss.conn, req.data, req.len) != 0) { wss_close(a); return -1; }
    buf_t raw;
    buf_init(&raw);
    long long started_mono = mono_ms();
    int rc = conn_read_until(&a->wss.conn, &raw, "\r\n\r\n", WSS_HANDSHAKE_TIMEOUT_SEC * 1000);
    long long received_mono = mono_ms();
    long long received = now_ms();
    if (rc <= 0) { log_debug("WSS handshake read failed rc=%d", rc); wss_close(a); return -1; }
    http_resp_t handshake;
    parse_http_resp(&raw, &handshake);
    log_debug("WSS handshake status=%d headers_len=%zu", handshake.status, strlen(handshake.headers));
    if (handshake.status == 409) {
        char reason[128];
        if (wss_schedule_reason_from_handshake(&handshake, reason, sizeof(reason))) {
            set_wss_disabled(a, reason);
            wss_close(a);
            return -2;
        }
        note_failure(a, 409);
        a->wss.pause_until_ms = received + WSS_PROTOCOL_PAUSE_SEC * 1000;
        wss_close(a);
        return -2;
    }
    if (handshake.status == 401 || handshake.status == 403 || handshake.status == 404) {
        note_failure(a, handshake.status);
        a->wss.pause_until_ms = received + WSS_PROTOCOL_PAUSE_SEC * 1000;
        wss_close(a);
        return -2;
    }
    if (handshake.status != 101 || !header_has_token(handshake.headers, "Upgrade", "websocket") ||
        !header_has_token(handshake.headers, "Connection", "Upgrade")) {
        log_debug("WSS handshake invalid upgrade status=%d", handshake.status);
        wss_close(a); return -1;
    }
    const char *got = header_get(handshake.headers, "Sec-WebSocket-Accept");
    if (!got || strcmp(got, accept)) {
        log_debug("WSS accept mismatch got=%s want=%s", got ? got : "(null)", accept);
        wss_close(a); return -1;
    }
    update_clock(a, &handshake, started_mono, received_mono, received);

    int hello = 0;
    long long deadline = received + WSS_HANDSHAKE_TIMEOUT_SEC * 1000;
    while (!hello && now_ms() < deadline) {
        if (wss_read_frames(a, &hello) < 0) break;
        if (!hello) {
            struct pollfd pfd = { a->wss.conn.fd_out, POLLIN, 0 };
            poll(&pfd, 1, 100);
        }
    }
    if (!hello) { wss_close(a); return -1; }
    a->wss.last_frame_ms = now_ms();
    a->wss.connected = 1;
    a->wss.backoff_sec = WSS_NETWORK_RETRY_SEC;
    a->wss.retry_at_ms = 0;
    note_success(a);
    log_info("WSS connected url=%s", a->wss.url);
    return 0;
}

static void manage_wss(agent_t *a, long long now) {
    if (!uses_wss(a)) {
        if (a->wss.connected || a->wss.conn.fd_out >= 0) wss_close(a);
        return;
    }
    if (a->wss.connected) {
        long long interval = a->wss.dynamic_interval_ms > 0
            ? a->wss.dynamic_interval_ms : (long long)DEFAULT_WSS_REPORT_INTERVAL * 1000;
        long long idle_timeout = interval + 15000;
        if (idle_timeout < 15000) idle_timeout = 15000;
        if (a->wss.last_frame_ms && now - a->wss.last_frame_ms > idle_timeout) {
            log_debug("WSS idle timeout after %lldms", now - a->wss.last_frame_ms);
            wss_close(a);
            a->wss.retry_at_ms = now + WSS_NETWORK_RETRY_SEC * 1000;
        }
        return;
    }
    if (now < a->wss.pause_until_ms || now < a->wss.retry_at_ms) return;
    int rc = wss_connect(a);
    if (rc == 0) return;
    if (rc == -2) {
        a->wss.retry_at_ms = now_ms() + WSS_PROTOCOL_PAUSE_SEC * 1000;
        return;
    }
    if (a->wss.backoff_sec < WSS_NETWORK_RETRY_SEC) a->wss.backoff_sec = WSS_NETWORK_RETRY_SEC;
    a->wss.retry_at_ms = now + (long long)a->wss.backoff_sec * 1000;
    a->wss.backoff_sec *= 2;
    if (a->wss.backoff_sec > WSS_NETWORK_RETRY_MAX_SEC) a->wss.backoff_sec = WSS_NETWORK_RETRY_MAX_SEC;
    log_debug("WSS retry in %ds", (int)((a->wss.retry_at_ms - now) / 1000));
}

static int wss_send_report(agent_t *a, const char *body) {
    if (!a->wss.connected || !uses_wss(a)) return -1;
    if (ws_send_frame(&a->wss.conn, 0x1, body, strlen(body)) != 0) {
        wss_close(a);
        return -1;
    }
    return 0;
}

static void tick(agent_t *a, long long now) {
    if (a->discovery_failed) { a->sample_count = 0; return; }
    if (a->paused_until_ms && now < a->paused_until_ms) { a->sample_count = 0; return; }
    if (a->paused_until_ms && now >= a->paused_until_ms) { a->paused_until_ms = 0; a->failures = 0; }

    int wss_on = uses_wss(a) && a->wss.connected;
    int report_interval = a->cfg.report_interval > 0 ? a->cfg.report_interval : DEFAULT_REPORT_INTERVAL;
    long long wss_interval = a->wss.dynamic_interval_ms > 0 ? a->wss.dynamic_interval_ms : DEFAULT_WSS_REPORT_INTERVAL * 1000;
    int wss_due = wss_on && (!a->last_report_ms || now - a->last_report_ms >= wss_interval);
    int collect = a->cfg.collect_interval;
    int sample_due = collect > 0 && (!a->last_sample_ms || now - a->last_sample_ms >= collect * 1000);
    int post_due = !wss_on && (!a->last_post_ms || now - a->last_post_ms >= report_interval * 1000);
    if (!wss_due && !post_due && !sample_due) return;
    long long mono = mono_ms();

    int full = (wss_due || post_due) && (!a->full_valid || now - a->full_at_ms >= report_interval * 1000);
    if (full) collect_basic(&a->basic);
    refresh_metrics(a, now, full);
    if (sample_due) append_sample(a, now, mono);
    if (!wss_due && !post_due) return;

    buf_t body;
    build_report_body(a, now, mono, &body);
    log_debug("report bytes=%zu samples=%d via=%s", body.len, a->sample_count, wss_due ? "wss" : "post");
    if (wss_due) {
        if (wss_send_report(a, body.data) == 0) {
            a->sample_count = 0;
            a->last_report_ms = now;
            return;
        }
        post_due = 1;
    }
    if (!post_due || !post_attempt_allowed(a, now, report_interval)) { a->sample_count = 0; return; }
    a->last_post_attempt_ms = now;
    buf_t headers;
    agent_headers(&headers, a);
    long long started_mono = mono_ms();
    int status = http_request(a, a->cfg.worker_url, "POST", body.data, headers.data, a->cfg.ua, &a->report_resp, HTTP_TIMEOUT_SEC);
    long long received_mono = mono_ms(), received = now_ms();
    http_resp_t *resp = &a->report_resp;
    if (status > 0) handle_report_response(a, resp, received, started_mono, received_mono);
    int ok = status >= 200 && status < 300;
    if (!ok && status >= 400) note_failure(a, status);
    if (ok) note_success(a);
    apply_report_result(a, ok, 0, now);
}

static int run_agent(const char *instance, const char *config_path, int debug, const char *version) {
    g_debug = debug;
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    paths_t paths;
    build_paths(&paths, instance, config_path);
    int lock = acquire_lock(&paths);
    if (lock < 0) {
        log_warn("another instance is already running (%s)", paths.lock_file);
        return 1;
    }
    agent_t *a = calloc(1, sizeof(agent_t));
    if (!a) { close(lock); return 1; }
    a->paths = paths;
    a->version = version ? version : AGENT_VERSION;
    a->wss.dynamic_interval_ms = DEFAULT_WSS_REPORT_INTERVAL * 1000;
    a->wss.conn.fd_in = a->wss.conn.fd_out = -1;
    if (read_config(paths.config_file, &a->cfg) != 0 || !*a->cfg.secret || !*a->cfg.worker_url) {
        log_warn("config missing SECRET or WORKER_URL: %s", paths.config_file);
        free(a); close(lock);
        return 1;
    }
    uint64_t rx = 0, tx = 0;
    if (read_net_bytes(a->cfg.iface, &rx, &tx) == 0) {
        a->prev_net_rx = rx; a->prev_net_tx = tx; a->prev_net_valid = 1; a->prev_net_ms = now_ms();
    }
    load_monthly_totals(a);
    collect_basic(&a->basic);
    log_info("cfsm-agent-c started config=%s id=%s mode=%s", paths.config_file,
             *a->cfg.server_id ? a->cfg.server_id : "(unbound)", a->cfg.mode);

    while (!g_stop && !a->discovery_failed) {
        long long now = now_ms();
        manage_wss(a, now);
        struct pollfd pfd;
        int nfds = 0;
        int timeout = 1000;
        if (a->wss.connected && a->wss.conn.fd_out >= 0) {
            pfd.fd = a->wss.conn.fd_out;
            pfd.events = POLLIN;
            pfd.revents = 0;
            nfds = 1;
        }
        if (a->wss.disabled) {
            /* no wss timer needed */
        } else {
            long long next = a->wss.retry_at_ms > now ? a->wss.retry_at_ms : 0;
            if (a->wss.pause_until_ms > now && (!next || a->wss.pause_until_ms < next)) next = a->wss.pause_until_ms;
            if (next) {
                long long wait = next - now;
                if (wait < timeout) timeout = (int)wait;
                if (timeout < 10) timeout = 10;
            }
        }
        int rc = poll(nfds ? &pfd : NULL, (nfds_t)nfds, timeout);
        if (rc < 0 && errno == EINTR) continue;
        if (rc > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
            wss_pump(a);
        }
        now = now_ms();
        network_tick(a, now);
        tick(a, now);
    }
    if (a->wss.conn.fd_out >= 0) wss_close(a);
    if (*a->pending_id) write_config(paths.config_file, &a->cfg);
    log_info("cfsm-agent-c stopped");
    free(a);
    close(lock);
    return 0;
}

typedef struct { char key[64]; char value[512]; } flag_t;

static int parse_flags(int argc, char **argv, int start, flag_t *flags, int max) {
    int n = 0;
    for (int i = start; i < argc && n < max; i++) {
        const char *arg = argv[i];
        if (*arg != '-') continue;
        const char *p = arg + 1;
        while (*p == '-') p++;
        const char *eq = strchr(p, '=');
        char key[64];
        const char *val = NULL;
        if (eq) {
            size_t kl = (size_t)(eq - p);
            if (kl >= sizeof(key)) continue;
            memcpy(key, p, kl); key[kl] = '\0';
            val = eq + 1;
        } else {
            xstrlcpy(key, p, sizeof(key));
            if (i + 1 < argc && argv[i+1][0] != '-') val = argv[++i];
        }
        for (int j = 0; j < n; j++) if (!strcmp(flags[j].key, key)) { n--; break; }
        xstrlcpy(flags[n].key, key, sizeof(flags[n].key));
        xstrlcpy(flags[n].value, val ? val : "1", sizeof(flags[n].value));
        n++;
    }
    return n;
}

static const char *flag_get(flag_t *flags, int n, const char *key) {
    for (int i = n - 1; i >= 0; i--) if (!strcmp(flags[i].key, key)) return flags[i].value;
    return NULL;
}

static void self_exe(char *out, size_t n) {
    ssize_t len = readlink("/proc/self/exe", out, n - 1);
    if (len > 0) out[len] = '\0';
    else xstrlcpy(out, "/usr/local/bin/cf-probe", n);
}

static int copy_file(const char *src, const char *dst) {
    FILE *in = fopen(src, "rb");
    if (!in) return -1;
    mkdir_parent(dst);
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.tmp", dst);
    FILE *out = fopen(tmp, "wb");
    if (!out) { fclose(in); return -1; }
    char buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
    fclose(in); fclose(out);
    chmod(tmp, 0755);
    return rename(tmp, dst);
}

static int cmd_install(int argc, char **argv, const char *instance) {
    flag_t flags[64];
    int n = parse_flags(argc, argv, 2, flags, 64);
    paths_t paths;
    build_paths(&paths, instance, NULL);
    cfg_t cfg;
    if (read_config(paths.config_file, &cfg) != 0) config_defaults(&cfg);
#define APPLY(k, field) do { const char *v = flag_get(flags, n, k); if (v) xstrlcpy(field, v, sizeof(field)); } while (0)
#define APPLY_INT(k, field) do { const char *v = flag_get(flags, n, k); if (v) field = parse_int(v, field); } while (0)
    APPLY("id", cfg.server_id);
    APPLY("secret", cfg.secret);
    APPLY("url", cfg.worker_url);
    APPLY("name", cfg.name);
    APPLY_INT("interval", cfg.report_interval);
    APPLY_INT("report_interval", cfg.report_interval);
    APPLY_INT("collect_interval", cfg.collect_interval);
    APPLY_INT("collect", cfg.collect_interval);
    APPLY("ct", cfg.ct); APPLY("cu", cfg.cu); APPLY("cm", cfg.cm); APPLY("bd", cfg.bd);
    for (int i = 0; i < MAX_NODES; i++) {
        char key[16];
        snprintf(key, sizeof(key), "node_%d", i + 1);
        APPLY(key, cfg.node[i]);
    }
    APPLY("interface", cfg.iface); APPLY("iface", cfg.iface); APPLY("interfaces", cfg.iface);
    APPLY_INT("reset_day", cfg.reset_day);
    APPLY("connection_mode", cfg.mode);
    APPLY("ping_mode", cfg.ping_mode);
    APPLY("ua", cfg.ua);
    const char *au = flag_get(flags, n, "auto_update");
    if (au) cfg.auto_update = !strcmp(au, "0") ? 0 : 1;
#undef APPLY
#undef APPLY_INT
    normalize_config(&cfg);
    if (write_config(paths.config_file, &cfg) != 0) {
        log_warn("failed to write %s", paths.config_file);
        return 1;
    }
    char exe[512];
    self_exe(exe, sizeof(exe));
    if (copy_file(exe, paths.binary_file) != 0) {
        log_warn("failed to copy binary to %s", paths.binary_file);
        return 1;
    }
    char unit[2048];
    snprintf(unit, sizeof(unit),
        "[Unit]\nDescription=cfsm-agent-c\nAfter=network-online.target\nWants=network-online.target\n"
        "[Service]\nType=simple\nExecStart=%s run -config=%s\nRestart=always\nRestartSec=5\n"
        "[Install]\nWantedBy=multi-user.target\n", paths.binary_file, paths.config_file);
    mkdir_parent(paths.service_file);
    FILE *f = fopen(paths.service_file, "wb");
    if (!f) {
        log_warn("failed to write %s", paths.service_file);
        return 1;
    }
    fwrite(unit, 1, strlen(unit), f);
    fclose(f);
    if (access("/bin/systemctl", X_OK) == 0) {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "systemctl daemon-reload >/dev/null 2>&1; systemctl enable --now %s.service >/dev/null 2>&1", paths.service);
        system(cmd);
    }
    log_info("installed config=%s binary=%s service=%s", paths.config_file, paths.binary_file, paths.service_file);
    return 0;
}

static int cmd_uninstall(const char *instance) {
    paths_t paths;
    build_paths(&paths, instance, NULL);
    if (access("/bin/systemctl", X_OK) == 0) {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "systemctl disable --now %s.service >/dev/null 2>&1", paths.service);
        system(cmd);
    }
    unlink(paths.service_file);
    unlink(paths.binary_file);
    unlink(paths.config_file);
    unlink(paths.traffic_file);
    rmdir(paths.config_dir);
    log_info("uninstalled %s", paths.service);
    return 0;
}

static void print_help(void) {
    printf("cfsm-agent-c %s - lightweight Linux agent\n\n", AGENT_VERSION);
    printf("Usage:\n");
    printf("  cf-probe run [-config=PATH] [-instance=NAME] [-debug=0|1]\n");
    printf("  cf-probe install -id=ID -secret=SECRET -url=URL [options]\n");
    printf("  cf-probe uninstall [-instance=NAME]\n");
    printf("  cf-probe version\n\n");
    printf("Install options: -name -interval -collect_interval -ct -cu -cm -bd -node_1..4\n");
    printf("  -interface -reset_day -connection_mode=auto|http -ping_mode=tcp|icmp -ua -auto_update\n");
}

int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "install";
    const char *version = AGENT_VERSION;
    if (!strcmp(cmd, "version") || !strcmp(cmd, "-v") || !strcmp(cmd, "--version")) {
        printf("cfsm-agent-c %s\n", version);
        return 0;
    }
    if (!strcmp(cmd, "help") || !strcmp(cmd, "-h") || !strcmp(cmd, "--help")) {
        print_help();
        return 0;
    }
    flag_t runflags[32];
    int nf = 0;
    const char *config_path = NULL, *instance = NULL;
    int debug = getenv("CF_PROBE_DEBUG") && !strcmp(getenv("CF_PROBE_DEBUG"), "1");
    if (!strcmp(cmd, "run") || !strcmp(cmd, "start-foreground")) {
        nf = parse_flags(argc, argv, 2, runflags, 32);
        config_path = flag_get(runflags, nf, "config");
        instance = flag_get(runflags, nf, "instance");
        const char *d = flag_get(runflags, nf, "debug");
        if (d) debug = atoi(d);
        return run_agent(instance, config_path, debug, version);
    }
    if (!strcmp(cmd, "uninstall") || !strcmp(cmd, "remove") || !strcmp(cmd, "delete") || !strcmp(cmd, "purge")) {
        nf = parse_flags(argc, argv, 2, runflags, 32);
        instance = flag_get(runflags, nf, "instance");
        return cmd_uninstall(instance);
    }
    if (!strcmp(cmd, "install")) {
        nf = parse_flags(argc, argv, 2, runflags, 32);
        instance = flag_get(runflags, nf, "instance");
        return cmd_install(argc, argv, instance);
    }
    log_warn("unknown command: %s", cmd);
    print_help();
    return 1;
}
