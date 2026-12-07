/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 cfsm-agent-c contributors */
#include "platform.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/random.h>
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/sysctl.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#if defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/mount.h>
#endif
#endif
#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/vm_statistics.h>
#include <libproc.h>
#endif
#if defined(__FreeBSD__)
#include <sys/user.h>
#endif
#else
#include <direct.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <wchar.h>
#endif

static void copy_str(char *dst, size_t cap, const char *src) {
    if (!cap) return;
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int cfsm_net_init(void) {
#ifdef _WIN32
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0 ? 0 : -1;
#else
    return 0;
#endif
}

void cfsm_net_cleanup(void) {
#ifdef _WIN32
    WSACleanup();
#endif
}

long long cfsm_wall_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (long long)(u.QuadPart / 10000ULL) - 11644473600000LL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

long long cfsm_mono_ms(void) {
#ifdef _WIN32
    return (long long)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

void cfsm_random(void *buf, size_t len) {
#ifdef _WIN32
    BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#elif defined(__linux__)
    unsigned char *p = buf;
    while (len) {
        ssize_t n = getrandom(p, len, 0);
        if (n > 0) { p += n; len -= (size_t)n; }
        else if (n < 0 && errno == EINTR) continue;
        else break;
    }
#else
    arc4random_buf(buf, len);
#endif
}

int cfsm_set_nonblock(cfsm_fd_t fd) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket((SOCKET)fd, FIONBIO, &mode);
#else
    int flags = fcntl((int)fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl((int)fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

int cfsm_set_blocking(cfsm_fd_t fd) {
#ifdef _WIN32
    u_long mode = 0;
    return ioctlsocket((SOCKET)fd, FIONBIO, &mode);
#else
    int flags = fcntl((int)fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl((int)fd, F_SETFL, flags & ~O_NONBLOCK);
#endif
}

ssize_t cfsm_sock_read(cfsm_fd_t fd, void *buf, size_t len) {
#ifdef _WIN32
    return recv((SOCKET)fd, (char *)buf, (int)len, 0);
#else
    return read((int)fd, buf, len);
#endif
}

ssize_t cfsm_sock_write(cfsm_fd_t fd, const void *buf, size_t len) {
#ifdef _WIN32
    return send((SOCKET)fd, (const char *)buf, (int)len, 0);
#else
    return write((int)fd, buf, len);
#endif
}

int cfsm_sock_in_progress(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEALREADY;
#else
    return errno == EINPROGRESS || errno == EALREADY;
#endif
}

void cfsm_sock_close(cfsm_fd_t fd) {
#ifdef _WIN32
    if (fd >= 0) closesocket((SOCKET)fd);
#else
    if (fd >= 0) close((int)fd);
#endif
}

int cfsm_poll(cfsm_pollfd_t *fds, int nfds, int timeout_ms) {
#ifdef _WIN32
    return WSAPoll(fds, (ULONG)nfds, timeout_ms);
#else
    return poll(fds, (nfds_t)nfds, timeout_ms);
#endif
}

FILE *cfsm_popen(const char *cmd, const char *mode) {
#ifdef _WIN32
    return _popen(cmd, mode);
#else
    return popen(cmd, mode);
#endif
}

int cfsm_pclose(FILE *fp) {
#ifdef _WIN32
    return _pclose(fp);
#else
    return pclose(fp);
#endif
}

struct tm *cfsm_localtime_r(const time_t *t, struct tm *out) {
#ifdef _WIN32
    return localtime_s(out, t) == 0 ? out : NULL;
#else
    return localtime_r(t, out);
#endif
}

int cfsm_chmod_private(const char *path) {
#ifdef _WIN32
    (void)path;
    return 0;
#else
    return chmod(path, 0600);
#endif
}

static int make_dir_component(const char *path, size_t len) {
    char tmp[1024];
    if (!len || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len);
    tmp[len] = '\0';
    if (!*tmp) return 0;
#ifdef _WIN32
    if (_mkdir(tmp) == 0 || errno == EEXIST) return 0;
#else
    if (mkdir(tmp, 0755) == 0 || errno == EEXIST) return 0;
#endif
    return -1;
}

int cfsm_mkdir_p(const char *path) {
    size_t len = strlen(path);
    int rc = 0;
    for (size_t i = 1; i < len; i++) {
        if (path[i] == '/' || path[i] == '\\') {
            if (i > 1 && make_dir_component(path, i) != 0) rc = -1;
        }
    }
    if (make_dir_component(path, len) != 0) rc = -1;
    return rc;
}

void cfsm_dirname(char *dst, size_t cap, const char *path) {
    const char *slash = NULL;
    for (const char *p = path; *p; p++) {
        if (*p == '/' || *p == '\\') slash = p;
    }
    if (!slash) { copy_str(dst, cap, "."); return; }
    if (slash == path) { copy_str(dst, cap, "/"); return; }
    size_t n = (size_t)(slash - path);
    if (n >= cap) n = cap - 1;
    memcpy(dst, path, n);
    dst[n] = '\0';
}

int cfsm_getloadavg(double out[3]) {
#ifdef _WIN32
    out[0] = out[1] = out[2] = 0;
    return 0;
#else
    return getloadavg(out, 3) < 0 ? -1 : 0;
#endif
}

int cfsm_default_config_dir(char *dst, size_t cap, const char *instance) {
    const char *base = instance && *instance ? instance : "cf-probe";
#ifdef _WIN32
    const char *root = getenv("APPDATA");
    if (!root || !*root) root = getenv("LOCALAPPDATA");
    if (!root || !*root) root = "C:\\ProgramData";
    int n = snprintf(dst, cap, "%s\\%s", root, base);
#else
    const char *root = NULL;
    if (geteuid() == 0) root = "/etc/config";
    else {
        root = getenv("HOME");
        if (!root || !*root) root = ".";
    }
    int n = geteuid() == 0
        ? snprintf(dst, cap, "%s/%s", root, base)
        : snprintf(dst, cap, "%s/.%s", root, base);
#endif
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

intptr_t cfsm_lock_acquire(const char *path) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED ol;
    memset(&ol, 0, sizeof(ol));
    if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)) {
        CloseHandle(h);
        return -1;
    }
    return (intptr_t)h;
#else
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    if (ftruncate(fd, 0) == 0) {
        char info[256];
        int n = snprintf(info, sizeof(info), "pid=%ld\nconfig=%s\n", (long)getpid(), path);
        if (n > 0) {
            ssize_t written = write(fd, info, (size_t)n);
            (void)written;
        }
    }
    return fd;
#endif
}

void cfsm_lock_release(intptr_t lock) {
    if (lock < 0) return;
#ifdef _WIN32
    OVERLAPPED ol;
    memset(&ol, 0, sizeof(ol));
    UnlockFileEx((HANDLE)lock, 0, 1, 0, &ol);
    CloseHandle((HANDLE)lock);
#else
    close((int)lock);
#endif
}

int cfsm_wildcard_match(const char *pattern, const char *name) {
#ifdef _WIN32
    const char *p = pattern, *s = name;
    const char *star = NULL, *retry = NULL;
    while (*s) {
        if (*p == '?' || *p == *s) { p++; s++; continue; }
        if (*p == '*') { star = p++; retry = s; continue; }
        if (star) { p = star + 1; s = ++retry; continue; }
        return 1;
    }
    while (*p == '*') p++;
    return *p ? 0 : 1;
#else
    return fnmatch(pattern, name, 0) == 0;
#endif
}

#if defined(__linux__)

void cfsm_read_mem(cfsm_mem_t *out) { memset(out, 0, sizeof(*out)); }
int cfsm_read_net(const char *wanted, cfsm_iface_match_fn match, cfsm_net_t *out) {
    (void)wanted; (void)match; memset(out, 0, sizeof(*out)); return -1;
}
void cfsm_read_cpu(cfsm_cpu_t *out) { memset(out, 0, sizeof(*out)); }
int64_t cfsm_boot_time_ms(void) { return 0; }
void cfsm_read_system(cfsm_system_t *out) { memset(out, 0, sizeof(*out)); }
void cfsm_read_disk(cfsm_disk_t *out) { memset(out, 0, sizeof(*out)); }
cfsm_disk_io_t cfsm_read_disk_io(const cfsm_disk_t *disk) {
    (void)disk; cfsm_disk_io_t d; memset(&d, 0, sizeof(d)); return d;
}

#else

#if defined(__APPLE__) || defined(__FreeBSD__)
static int sysctl_u64(const char *name, uint64_t *out) {
    uint64_t v = 0;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) != 0) return -1;
    *out = v;
    return 0;
}
static int sysctl_str(const char *name, char *dst, size_t cap) {
    char buf[512] = "";
    size_t len = sizeof(buf);
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0 || !len) return -1;
    buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
    copy_str(dst, cap, buf);
    return 0;
}
#endif

void cfsm_read_mem(cfsm_mem_t *out) {
    memset(out, 0, sizeof(*out));
#if defined(__APPLE__)
    uint64_t total = 0;
    if (sysctl_u64("hw.memsize", &total) == 0) out->total = total / 1024;
    vm_statistics64_data_t vm;
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info_t)&vm, &count) == 0) {
        uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
        uint64_t avail = (uint64_t)(vm.free_count + vm.inactive_count + vm.wire_count);
        uint64_t used_pages = out->total ? (out->total * 1024 / page) : 0;
        out->used = used_pages > avail ? (used_pages - avail) * page / 1024 : 0;
    }
#elif defined(__FreeBSD__)
    uint64_t pages = 0, free_pages = 0, inactive = 0, cache = 0, wire = 0, phys = 0;
    (void)sysctl_u64("hw.physmem", &phys);
    (void)sysctl_u64("vm.stats.vm.v_page_count", &pages);
    (void)sysctl_u64("vm.stats.vm.v_free_count", &free_pages);
    (void)sysctl_u64("vm.stats.vm.v_inactive_count", &inactive);
    (void)sysctl_u64("vm.stats.vm.v_cache_count", &cache);
    (void)sysctl_u64("vm.stats.vm.v_wire_count", &wire);
    uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    out->total = phys / 1024;
    uint64_t avail = free_pages + inactive + cache;
    out->used = pages > avail ? (pages - avail) * page / 1024 : 0;
#else
    FILE *f = fopen("/proc/meminfo", "rb");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            unsigned long long v = 0;
            if (sscanf(line, "MemTotal: %llu", &v) == 1) out->total = v;
            else if (sscanf(line, "MemAvailable: %llu", &v) == 1) out->used = out->total ? out->total - v / 1024 : 0;
        }
        fclose(f);
    }
#endif
}

int cfsm_read_net(const char *wanted, cfsm_iface_match_fn match, cfsm_net_t *out) {
    memset(out, 0, sizeof(*out));
    if (!match) return -1;
    int matched = 0;
#if defined(__APPLE__) || defined(__FreeBSD__)
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return -1;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || !ifa->ifa_data) continue;
        if (match(ifa->ifa_name, wanted) == 0) continue;
        struct if_data *d = (struct if_data *)ifa->ifa_data;
        out->rx += (uint64_t)d->ifi_ibytes;
        out->tx += (uint64_t)d->ifi_obytes;
        matched++;
    }
    freeifaddrs(ifap);
#elif defined(_WIN32)
    ULONG size = 0;
    if (GetIfTable(NULL, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER) return -1;
    MIB_IFTABLE *table = (MIB_IFTABLE *)malloc(size);
    if (!table) return -1;
    if (GetIfTable(table, &size, FALSE) != NO_ERROR) { free(table); return -1; }
    for (ULONG i = 0; i < table->dwNumEntries; i++) {
        MIB_IFROW *row = &table->table[i];
        char name[256] = "";
        WideCharToMultiByte(CP_ACP, 0, row->wszName, -1, name, sizeof(name), NULL, NULL);
        if (match(name, wanted) == 0) continue;
        out->rx += row->dwInOctets;
        out->tx += row->dwOutOctets;
        matched++;
    }
    free(table);
#endif
    return matched ? 0 : -1;
}

void cfsm_read_cpu(cfsm_cpu_t *out) {
    memset(out, 0, sizeof(*out));
#if defined(__APPLE__)
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    host_cpu_load_info_data_t info;
    if (host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, (host_info_t)&info, &count) == 0) {
        for (int i = 0; i < CPU_STATE_MAX; i++) out->total += info.cpu_ticks[i];
        out->idle = info.cpu_ticks[CPU_STATE_IDLE];
    }
#elif defined(__FreeBSD__)
    int ticks[5] = {0};
    size_t len = sizeof(ticks);
    if (sysctlbyname("kern.cp_time", ticks, &len, NULL, 0) == 0) {
        for (int i = 0; i < 5; i++) out->total += (uint64_t)ticks[i];
        out->idle = (uint64_t)ticks[4];
    }
#elif defined(_WIN32)
    FILETIME idle, kernel, user;
    if (GetSystemTimes(&idle, &kernel, &user)) {
        ULARGE_INTEGER i, k, u;
        i.LowPart = idle.dwLowDateTime; i.HighPart = idle.dwHighDateTime;
        k.LowPart = kernel.dwLowDateTime; k.HighPart = kernel.dwHighDateTime;
        u.LowPart = user.dwLowDateTime; u.HighPart = user.dwHighDateTime;
        out->idle = i.QuadPart;
        out->total = i.QuadPart + u.QuadPart + (k.QuadPart > i.QuadPart ? k.QuadPart - i.QuadPart : 0);
    }
#endif
}

int64_t cfsm_boot_time_ms(void) {
#if defined(__APPLE__) || defined(__FreeBSD__)
    struct timeval tv;
    size_t len = sizeof(tv);
    if (sysctlbyname("kern.boottime", &tv, &len, NULL, 0) == 0 && tv.tv_sec > 0)
        return (int64_t)tv.tv_sec * 1000;
#elif defined(_WIN32)
    return cfsm_wall_ms() - (long long)GetTickCount64();
#endif
    return 0;
}

void cfsm_read_system(cfsm_system_t *out) {
    memset(out, 0, sizeof(*out));
    out->boot_time_ms = cfsm_boot_time_ms();
    double avg[3] = {0, 0, 0};
    if (cfsm_getloadavg(avg) == 0)
        snprintf(out->loadavg, sizeof(out->loadavg), "%.2f %.2f %.2f", avg[0], avg[1], avg[2]);
    else
        copy_str(out->loadavg, sizeof(out->loadavg), "0 0 0");

#if defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    out->cores = si.dwNumberOfProcessors > 0 ? (int)si.dwNumberOfProcessors : 1;
    switch (si.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64: copy_str(out->arch, sizeof(out->arch), "amd64"); break;
    case PROCESSOR_ARCHITECTURE_ARM64: copy_str(out->arch, sizeof(out->arch), "arm64"); break;
    case PROCESSOR_ARCHITECTURE_INTEL: copy_str(out->arch, sizeof(out->arch), "386"); break;
    default: copy_str(out->arch, sizeof(out->arch), "unknown"); break;
    }
    copy_str(out->kernel, sizeof(out->kernel), "windows");
    HKEY key = NULL;
    char value[256] = "";
    DWORD len = sizeof(value);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &key) == 0) {
        DWORD type = REG_SZ;
        if (RegQueryValueExA(key, "ProductName", NULL, &type, (LPBYTE)value, &len) == 0) {
            value[sizeof(value) - 1] = '\0';
            snprintf(out->os, sizeof(out->os), "%s", value);
        }
        len = sizeof(value);
        if (RegQueryValueExA(key, "CurrentBuild", NULL, &type, (LPBYTE)value, &len) == 0) {
            value[sizeof(value) - 1] = '\0';
            snprintf(out->kernel, sizeof(out->kernel), "%s", value);
        }
        RegCloseKey(key);
    }
    key = NULL;
    len = sizeof(value);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &key) == 0) {
        DWORD type = REG_SZ;
        if (RegQueryValueExA(key, "ProcessorNameString", NULL, &type, (LPBYTE)value, &len) == 0) {
            value[sizeof(value) - 1] = '\0';
            copy_str(out->cpu_info, sizeof(out->cpu_info), value);
        }
        RegCloseKey(key);
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do { out->processes++; } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
#else
    struct utsname ut;
    if (uname(&ut) == 0) {
        copy_str(out->kernel, sizeof(out->kernel), ut.release);
#if defined(__x86_64__)
        copy_str(out->arch, sizeof(out->arch), "amd64");
#elif defined(__aarch64__) || defined(__arm64__)
        copy_str(out->arch, sizeof(out->arch), "arm64");
#else
        copy_str(out->arch, sizeof(out->arch), ut.machine);
#endif
    }
#if defined(__APPLE__)
    char ver[128] = "";
    if (sysctl_str("kern.osproductversion", ver, sizeof(ver)) == 0)
        snprintf(out->os, sizeof(out->os), "macOS %s", ver);
    else
        copy_str(out->os, sizeof(out->os), "macOS");
    sysctl_str("hw.model", out->cpu_info, sizeof(out->cpu_info));
    int nproc = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (nproc > 1) out->processes = nproc - 1;
#elif defined(__FreeBSD__)
    snprintf(out->os, sizeof(out->os), "FreeBSD %s", ut.release);
    sysctl_str("hw.model", out->cpu_info, sizeof(out->cpu_info));
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t len = 0;
    if (sysctl(mib, 3, NULL, &len, NULL, 0) == 0 && len > sizeof(struct kinfo_proc))
        out->processes = (int)(len / sizeof(struct kinfo_proc));
#endif
    if (!*out->cpu_info) copy_str(out->cpu_info, sizeof(out->cpu_info), out->arch);
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    out->cores = cores > 0 ? (int)cores : 1;
#endif
}

void cfsm_read_disk(cfsm_disk_t *out) {
    memset(out, 0, sizeof(*out));
#if defined(__APPLE__) || defined(__FreeBSD__)
    int count = getfsstat(NULL, 0, MNT_NOWAIT);
    if (count <= 0) return;
    struct statfs *stats = (struct statfs *)calloc((size_t)count, sizeof(*stats));
    if (!stats) return;
    count = getfsstat(stats, (int)((size_t)count * sizeof(*stats)), MNT_NOWAIT);
    if (count < 0) count = 0;
    for (int i = 0; i < count; i++) {
        struct statfs *st = &stats[i];
        if (st->f_bsize <= 0 || st->f_blocks < st->f_bfree) continue;
        uint64_t total = (uint64_t)st->f_blocks * (uint64_t)st->f_bsize / 1024;
        uint64_t used = ((uint64_t)st->f_blocks - (uint64_t)st->f_bfree) * (uint64_t)st->f_bsize / 1024;
        int seen = 0;
        for (int j = 0; j < out->count; j++) {
            if (out->major[j] == (unsigned int)st->f_fsid.val[0] && out->minor[j] == (unsigned int)st->f_fsid.val[1]) {
                seen = 1;
                break;
            }
        }
        if (seen || out->count >= CFSM_MAX_DISK_DEVICES) continue;
        out->major[out->count] = (unsigned int)st->f_fsid.val[0];
        out->minor[out->count] = (unsigned int)st->f_fsid.val[1];
        out->count++;
        out->total += total;
        out->used += used;
    }
    size_t pos = 0;
    for (int i = 0; i < out->count; i++) {
        int n = snprintf(out->fingerprint + pos, sizeof(out->fingerprint) - pos, "%s%u:%u",
                         i ? "," : "", out->major[i], out->minor[i]);
        if (n < 0 || (size_t)n >= sizeof(out->fingerprint) - pos) break;
        pos += (size_t)n;
    }
    free(stats);
#elif defined(_WIN32)
    WCHAR drives[512] = {0};
    GetLogicalDriveStringsW(512, drives);
    for (WCHAR *d = drives; *d; d += wcslen(d) + 1) {
        UINT type = GetDriveTypeW(d);
        if (type != DRIVE_FIXED) continue;
        ULARGE_INTEGER freeb, totalb, totalc;
        if (!GetDiskFreeSpaceExW(d, &freeb, &totalb, &totalc)) continue;
        DWORD serial = 0;
        GetVolumeInformationW(d, NULL, 0, &serial, NULL, NULL, NULL, 0);
        int seen = 0;
        for (int i = 0; i < out->count; i++) if (out->major[i] == serial) { seen = 1; break; }
        if (seen || out->count >= CFSM_MAX_DISK_DEVICES) continue;
        out->major[out->count++] = serial;
        out->total += totalb.QuadPart / 1024;
        out->used += (totalb.QuadPart - freeb.QuadPart) / 1024;
    }
    size_t pos = 0;
    for (int i = 0; i < out->count; i++) {
        int n = snprintf(out->fingerprint + pos, sizeof(out->fingerprint) - pos, "%s%u",
                         i ? "," : "", out->major[i]);
        if (n < 0 || (size_t)n >= sizeof(out->fingerprint) - pos) break;
        pos += (size_t)n;
    }
#endif
}

cfsm_disk_io_t cfsm_read_disk_io(const cfsm_disk_t *disk) {
    (void)disk;
    cfsm_disk_io_t d;
    memset(&d, 0, sizeof(d));
    return d;
}

#endif
