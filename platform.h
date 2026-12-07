/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 cfsm-agent-c contributors */
#ifndef CFSM_PLATFORM_H
#define CFSM_PLATFORM_H

#ifndef _WIN32
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>

#ifndef _SSIZE_T_DEFINED
typedef intptr_t ssize_t;
#define _SSIZE_T_DEFINED
#endif
typedef intptr_t cfsm_fd_t;
typedef SOCKET cfsm_socket_t;
typedef SOCKET cfsm_poll_fd_t;
typedef WSAPOLLFD cfsm_pollfd_t;

#ifndef POLLIN
#define POLLIN 0x0001
#define POLLPRI 0x0002
#define POLLOUT 0x0004
#define POLLERR 0x0008
#define POLLHUP 0x0010
#define POLLNVAL 0x0020
#endif

#ifndef SHUT_WR
#define SHUT_WR SD_SEND
#endif

#define CFSM_PATH_SEP '\\'
#else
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
#include <signal.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/utsname.h>
#include <unistd.h>

typedef int cfsm_fd_t;
typedef int cfsm_socket_t;
typedef int cfsm_poll_fd_t;
typedef struct pollfd cfsm_pollfd_t;

#define CFSM_PATH_SEP '/'
#endif

#define CFSM_MAX_DISK_DEVICES 64

typedef struct {
    uint64_t total, used, swap_total, swap_used;
} cfsm_mem_t;

typedef struct {
    uint64_t rx, tx;
} cfsm_net_t;

typedef struct {
    uint64_t total, idle;
} cfsm_cpu_t;

typedef struct {
    uint64_t total, used;
    unsigned int major[CFSM_MAX_DISK_DEVICES];
    unsigned int minor[CFSM_MAX_DISK_DEVICES];
    int count;
    char fingerprint[512];
} cfsm_disk_t;

typedef struct {
    uint64_t read_bytes, write_bytes, read_ops, write_ops, read_ms, write_ms, io_ticks;
    int devices;
    char fingerprint[512];
} cfsm_disk_io_t;

typedef struct {
    int64_t boot_time_ms;
    char loadavg[64];
    char os[160];
    char arch[32];
    char kernel[128];
    char cpu_info[256];
    int cores;
    int processes;
    int tcp_conn;
    int udp_conn;
} cfsm_system_t;

typedef int (*cfsm_iface_match_fn)(const char *name, const char *wanted);

int cfsm_net_init(void);
void cfsm_net_cleanup(void);
long long cfsm_wall_ms(void);
long long cfsm_mono_ms(void);
void cfsm_random(void *buf, size_t len);
int cfsm_set_nonblock(cfsm_fd_t fd);
int cfsm_set_blocking(cfsm_fd_t fd);
ssize_t cfsm_sock_read(cfsm_fd_t fd, void *buf, size_t len);
ssize_t cfsm_sock_write(cfsm_fd_t fd, const void *buf, size_t len);
int cfsm_sock_in_progress(void);
void cfsm_sock_close(cfsm_fd_t fd);
int cfsm_poll(cfsm_pollfd_t *fds, int nfds, int timeout_ms);
FILE *cfsm_popen(const char *cmd, const char *mode);
int cfsm_pclose(FILE *fp);
struct tm *cfsm_localtime_r(const time_t *t, struct tm *out);
int cfsm_chmod_private(const char *path);
int cfsm_mkdir_p(const char *path);
intptr_t cfsm_lock_acquire(const char *path);
void cfsm_lock_release(intptr_t lock);
void cfsm_dirname(char *dst, size_t cap, const char *path);
int cfsm_getloadavg(double out[3]);
int cfsm_default_config_dir(char *dst, size_t cap, const char *instance);
int cfsm_wildcard_match(const char *pattern, const char *name);

void cfsm_read_mem(cfsm_mem_t *out);
int cfsm_read_net(const char *wanted, cfsm_iface_match_fn match, cfsm_net_t *out);
void cfsm_read_cpu(cfsm_cpu_t *out);
int64_t cfsm_boot_time_ms(void);
void cfsm_read_system(cfsm_system_t *out);
void cfsm_read_disk(cfsm_disk_t *out);
cfsm_disk_io_t cfsm_read_disk_io(const cfsm_disk_t *disk);

#endif
