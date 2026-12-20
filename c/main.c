/* SPDX-License-Identifier: GPL-3.0-or-later */
/* 命令行入口负责选项检查、工作目录切换和引擎生命周期；网络收发由服务器模块负责。 */
#include "mosdns.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void usage(void) {
    puts("mosdns-c fixed splitter: stats [--file snapshot.json] | flush [-s socket | -c config] [-d directory] <group|all-foreign|all> | version | check [-c config] [-d directory] | start [-c config] [-d directory] [--cpu workers]");
}
static int run_flush(int argc, char **argv) {
    const char *sock_arg = NULL, *config = "config.conf", *dir = NULL, *target = NULL;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(); return 0; }
        if (!strcmp(argv[i], "-s") || !strcmp(argv[i], "--socket")) {
            if (i + 1 >= argc) { fputs("missing value for -s\n", stderr); return 1; }
            sock_arg = argv[++i];
        } else if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) {
            if (i + 1 >= argc) { fputs("missing value for -c\n", stderr); return 1; }
            config = argv[++i];
        } else if (!strcmp(argv[i], "-d") || !strcmp(argv[i], "--dir")) {
            if (i + 1 >= argc) { fputs("missing value for -d\n", stderr); return 1; }
            dir = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown option: %s\n", argv[i]); return 1;
        } else if (!target) {
            target = argv[i];
        } else {
            fputs("flush takes a single group target\n", stderr); return 1;
        }
    }
    if (!target || !*target || strlen(target) > 32 || strpbrk(target, " \t\r\n")) {
        fputs("usage: flush [-s socket | -c config] [-d directory] <group|all-foreign|all>\n", stderr);
        return 1;
    }
    if (dir && chdir(dir)) { fprintf(stderr, "chdir: %s\n", strerror(errno)); return 1; }
    char sock_path[128], err[MD_ERROR_SIZE] = {0};
    if (sock_arg) {
        if (strlen(sock_arg) >= sizeof(sock_path)) { fputs("socket path too long\n", stderr); return 1; }
        strcpy(sock_path, sock_arg);
    } else if (md_control_read_socket_path(config, sock_path, sizeof(sock_path), err)) {
        fprintf(stderr, "%s\n", err); return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) { fputs("socket path too long\n", stderr); return 1; }
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, sock_path);
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { fprintf(stderr, "socket: %s\n", strerror(errno)); return 1; }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        fprintf(stderr, "connect %s: %s\n", sock_path, strerror(errno)); close(fd); return 1;
    }
    char req[96], reply[256];
    int n = snprintf(req, sizeof(req), "flush %s\n", target);
    if (n <= 0 || (size_t)n >= sizeof(req)) { close(fd); return 1; }
    size_t sent = 0;
    while (sent < (size_t)n) {
        ssize_t w = send(fd, req + sent, (size_t)n - sent, 0);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { fprintf(stderr, "send flush failed: %s\n", strerror(errno)); close(fd); return 1; }
        sent += (size_t)w;
    }
    size_t got = 0;
    while (got + 1 < sizeof(reply)) {
        struct pollfd pfd = {fd, POLLIN, 0};
        int pr = poll(&pfd, 1, 2000);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        ssize_t r = recv(fd, reply + got, sizeof(reply) - 1 - got, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
        if (memchr(reply, '\n', got)) break;
    }
    close(fd);
    reply[got] = 0;
    if (!strncmp(reply, "ok ", 3)) { fputs(reply, stdout); return 0; }
    fprintf(stderr, "%s", got ? reply : "flush: no reply from server\n");
    return 1;
}
int main(int argc, char **argv) {
    if (argc == 1 || !strcmp(argv[1], "help") || !strcmp(argv[1], "--help") || !strcmp(argv[1], "-h")) {
        usage(); return 0;
    }
    if (!strcmp(argv[1], "version")) {
        if (argc != 2) { fputs("version takes no arguments\n", stderr); return 1; }
        puts("mosdns-c 0.1.4 fixed-splitter"); return 0;
    }
    if (!strcmp(argv[1], "stats")) {
        if (argc == 2) return md_stats_show("/tmp/diversion-dns-stats.json");
        if (argc == 4 && !strcmp(argv[2], "--file")) return md_stats_show(argv[3]);
        fputs("usage: stats [--file /absolute/snapshot.json]\n", stderr); return 1;
    }
    if (!strcmp(argv[1], "flush")) return run_flush(argc, argv);
    bool check = !strcmp(argv[1], "check");
    if (!check && strcmp(argv[1], "start")) {
        fprintf(stderr, "unsupported command: %s\n", argv[1]); return 1;
    }
    const char *config = "config.conf", *dir = NULL;
    unsigned workers = 4;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(); return 0; }
        if (i + 1 >= argc) { fprintf(stderr, "missing value: %s\n", argv[i]); return 1; }
        if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) config = argv[++i];
        else if (!strcmp(argv[i], "-d") || !strcmp(argv[i], "--dir")) dir = argv[++i];
        else if (!strcmp(argv[i], "--cpu") && !check) {
            char *end; errno = 0; const char *s = argv[++i];
            unsigned long n = strtoul(s, &end, 10);
            if (errno || !*s || *end || n < 1 || n > 64) {
                fputs("--cpu must be between 1 and 64\n", stderr); return 1;
            }
            workers = (unsigned)n;
        } else { fprintf(stderr, "unknown option: %s\n", argv[i]); return 1; }
    }
    /* 先切换目录，使配置和规则文件使用同一套相对路径基准。 */
    if (dir && chdir(dir)) { fprintf(stderr, "chdir: %s\n", strerror(errno)); return 1; }
    char err[MD_ERROR_SIZE] = {0};
    md_engine *e = md_engine_load(config, check, err);
    if (!e) { fprintf(stderr, "%s\n", err); return 1; }
    /* check 验证固定配置并加载规则文件，不启动监听器、不写 nft（只读检查集合元数据并告警）。 */
    if (check) {
        puts("configuration and rule files valid (no listeners/upstream connections or nft writes; runtime resources not fully checked)");
        md_engine_free(e); return 0;
    }
    /* 客户端提前断开 TCP 时，把写失败交给正常错误路径处理，避免进程被 SIGPIPE 终止。 */
    signal(SIGPIPE, SIG_IGN);
    int result = md_server_run(e, workers, err);
    /* md_server_run 返回后工作线程已退出，再释放引擎并等待可能的缓存刷新。 */
    md_engine_free(e);
    if (result) fprintf(stderr, "%s\n", err);
    return result ? 1 : 0;
}
