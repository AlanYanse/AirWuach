/* airwuachd <btsnoop_log> [app_pid]: follows the HCI snoop log, prints LE adverts.
   Output: ADV <btsnoop_us> <mac> <addr_type> <event_type> <rssi> <data_hex> */
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

static void oom(int pid) {
    char path[48];
    snprintf(path, sizeof path, "/proc/%d/oom_score_adj", pid);
    FILE *f = fopen(path, "w");
    if (f) { fputs("-1000", f); fclose(f); }
}

static void parse(const uint8_t *d, uint32_t n, uint64_t ts) {
    /* H4 event 0x04, LE Meta 0x3E, subevent 0x02 = Advertising Report */
    if (n < 5 || d[0] != 0x04 || d[1] != 0x3E || d[3] != 0x02) return;
    uint32_t i = 5;
    for (int r = 0; r < d[4]; r++) {
        if (i + 10 > n) return;
        uint8_t len = d[i + 8];
        if (i + 10 + len > n) return;
        const uint8_t *a = d + i + 2;
        printf("ADV %llu %02X:%02X:%02X:%02X:%02X:%02X %u %u %d ",
               (unsigned long long)ts, a[5], a[4], a[3], a[2], a[1], a[0],
               d[i + 1], d[i], (int8_t)d[i + 9 + len]);
        for (int k = 0; k < len; k++) printf("%02X", d[i + 9 + k]);
        putchar('\n');
        i += 10 + len;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <log> [pid]\n", argv[0]); return 2; }
    int pid = argc > 2 ? atoi(argv[2]) : 0, fd = -1, ticks = 0;
    off_t off = 0, skip = 0;
    struct stat st, now;
    uint8_t h[24], buf[4096];
    setvbuf(stdout, NULL, _IOLBF, 0);
    oom(getpid());
    for (;;) {
        if (ticks++ % 40 == 0) {            /* about every 2 s when idle */
            if (pid > 0) {
                if (kill(pid, 0) != 0) return 0;
                oom(pid);                   /* ActivityManager overwrites it */
            }
            if (fflush(stdout) != 0) return 0;
        }
        if (fd < 0) {
            fd = open(argv[1], O_RDONLY);
            if (fd < 0) { usleep(50000); continue; }
            fstat(fd, &st);
            off = 16;
            skip = st.st_size;              /* ignore history */
        }
        if (pread(fd, h, 24, off) == 24) {
            uint32_t n = be32(h + 4);
            if (n <= sizeof buf) {
                if (pread(fd, buf, n, off + 24) == (ssize_t)n) {
                    if (off >= skip)
                        parse(buf, n, (uint64_t)be32(h + 16) << 32 | be32(h + 20));
                    off += 24 + n;
                    continue;
                }
            } else { close(fd); fd = -1; usleep(200000); continue; }
        }
        /* no complete record: detect rotation or truncation */
        if (stat(argv[1], &now) == 0 && (now.st_ino != st.st_ino || now.st_size < off)) {
            close(fd); fd = -1;
        }
        usleep(50000);
    }
}
