/*
 * wire: a raw conserver protocol client for the tests.  It connects to
 * the server (127.0.0.1 unless -h gives another numeric address, IPv4 or
 * IPv6), follows a script read from stdin, and prints exactly what goes
 * over the wire.  -s binds the client to a source address first.  With
 * -u, it connects to the Unix domain socket directory/port instead, as
 * console does in a --with-uds build (where -M names that directory).
 *
 * usage: wire [-h address] [-s source-address] port <script
 *        wire -u directory port <script
 *
 * Script lines:
 *   L text     send "text\r\n"
 *   B bytes    send bytes, with \r \n \t \\ \xNN and \NNN (octal) escapes
 *   W secs     wait and read for that long
 *   H count    open count more connections, and hold them until the end;
 *              shows whether the server greeted all of them
 *
 * What's sent is shown as "> text"; what's received as "  < text", with
 * \r\n shown as a line break, 0xFF as <IAC>, and other control bytes as
 * \xNN.  "  <EOF>" means the server closed the connection, and ends the
 * script.  After each line of the script, wire reads until the server
 * has been quiet for a moment.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netdb.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define GREETING 5000  /* ms to wait for the server's greeting */
#define FIRST_WAIT 500 /* ms to wait for the start of a reply */
#define QUIET 200      /* ms of silence that ends a reply */

static int sock;
static int eof;

static long now_ms(void) {
    struct timeval tv;

    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000L + tv.tv_usec / 1000;
}

/* show received bytes; at_bol tracks whether a line prefix is due */
static void show(const unsigned char *buf, size_t len) {
    static int at_bol = 1;
    size_t i;

    for (i = 0; i < len; i++) {
        unsigned char c = buf[i];

        if (at_bol) {
            fputs("  < ", stdout);
            at_bol = 0;
        }
        if (c == '\r' && i + 1 < len && buf[i + 1] == '\n') {
            continue;
        } else if (c == '\n') {
            putchar('\n');
            at_bol = 1;
        } else if (c == 0xff) {
            fputs("<IAC>", stdout);
        } else if (c < 0x20 || c >= 0x7f) {
            printf("\\x%02x", c);
        } else {
            putchar(c);
        }
    }
    if (len == 0 && !at_bol) {
        putchar('\n');
        at_bol = 1;
    }
}

/* read until the server has been quiet for QUIET ms, after waiting up to
 * first_ms for the first byte
 */
static void slurp(long first_ms) {
    long deadline = now_ms() + first_ms;
    unsigned char buf[65536];

    while (!eof) {
        struct pollfd pfd;
        long left = deadline - now_ms();
        ssize_t n;

        if (left <= 0)
            break;
        pfd.fd = sock;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, (int)left) <= 0)
            break;
        n = read(sock, buf, sizeof(buf));
        if (n <= 0) {
            eof = 1;
            break;
        }
        show(buf, (size_t)n);
        deadline = now_ms() + QUIET;
    }
    show(buf, 0); /* end a partial line */
    if (eof)
        puts("  <EOF>");
    fflush(stdout);
}

/* decode the escapes in s, in place; returns the length */
static size_t unescape(char *s) {
    char *in = s, *out = s;

    while (*in) {
        if (*in != '\\' || in[1] == '\0') {
            *out++ = *in++;
            continue;
        }
        in++;
        switch (*in) {
        case 'r':
            *out++ = '\r';
            in++;
            break;
        case 'n':
            *out++ = '\n';
            in++;
            break;
        case 't':
            *out++ = '\t';
            in++;
            break;
        case 'x': {
            char hex[3] = {0, 0, 0};

            strncpy(hex, in + 1, 2);
            *out++ = (char)strtol(hex, NULL, 16);
            in += 1 + strlen(hex);
            break;
        }
        default:
            if (*in >= '0' && *in <= '7') {
                int v = 0, k;

                for (k = 0; k < 3 && *in >= '0' && *in <= '7'; k++)
                    v = v * 8 + (*in++ - '0');
                *out++ = (char)v;
            } else {
                *out++ = *in++;
            }
            break;
        }
    }
    return (size_t)(out - s);
}

static void send_all(const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(sock, buf, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            puts("  <write failed>");
            eof = 1;
            return;
        }
        buf += n;
        len -= (size_t)n;
    }
}

/* a numeric address (and port) for getaddrinfo */
static struct addrinfo *numeric(const char *host, const char *port) {
    struct addrinfo hints, *ai;

    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &ai) != 0)
        return NULL;
    return ai;
}

/* connect to where the first connection went; returns the socket or -1 */
static int another(void) {
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    int s;

    if (getpeername(sock, (struct sockaddr *)&ss, &len) < 0 ||
        (s = socket(ss.ss_family, SOCK_STREAM, 0)) < 0)
        return -1;
    if (connect(s, (struct sockaddr *)&ss, len) < 0) {
        close(s);
        return -1;
    }
    return s;
}

/* open and hold connections.  Waiting for each greeting keeps the server's
 * queue short; once one doesn't come, the server isn't accepting, so don't
 * wait for the rest.  (On macOS, a failed accept() closes the connection.)
 */
static void hold(int count) {
    int i, greeted = 0, waiting = 1;

    for (i = 0; i < count; i++) {
        struct pollfd pfd;
        char c;

        if ((pfd.fd = another()) < 0) {
            printf("  <connection failed: %s>\n", strerror(errno));
            fflush(stdout);
            return;
        }
        pfd.events = POLLIN;
        if (waiting && poll(&pfd, 1, 2000) == 1 && read(pfd.fd, &c, 1) == 1)
            greeted++;
        else
            waiting = 0;
    }
    printf("  (greeted: %s)\n", greeted == count ? "all" : "not all");
    fflush(stdout);
}

int main(int argc, char **argv) {
    const char *host = "127.0.0.1", *source = NULL, *dir = NULL;
    struct addrinfo *dst, *src = NULL;
    char line[4096];
    int opt;

    while ((opt = getopt(argc, argv, "h:s:u:")) != -1) {
        if (opt == 'h')
            host = optarg;
        else if (opt == 's')
            source = optarg;
        else if (opt == 'u')
            dir = optarg;
        else
            goto usage;
    }
    if (optind != argc - 1)
        goto usage;

    if (dir != NULL) {
        struct sockaddr_un sun;

        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        if ((size_t)snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/%s", dir,
                             argv[optind]) >= sizeof(sun.sun_path)) {
            printf("path too long: %s/%s\n", dir, argv[optind]);
            return 1;
        }
        if ((sock = socket(AF_UNIX, SOCK_STREAM, 0)) < 0) {
            perror("socket");
            return 1;
        }
        if (connect(sock, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
            printf("connect: %s\n", strerror(errno));
            return 1;
        }
        goto connected;
    }
    if ((dst = numeric(host, argv[optind])) == NULL) {
        printf("bad address %s port %s\n", host, argv[optind]);
        return 1;
    }
    if ((sock = socket(dst->ai_family, SOCK_STREAM, 0)) < 0) {
        perror("socket");
        return 1;
    }
    if (source != NULL) {
        if ((src = numeric(source, "0")) == NULL ||
            bind(sock, src->ai_addr, src->ai_addrlen) < 0) {
            printf("can't bind to %s\n", source);
            return 2;
        }
    }
    if (connect(sock, dst->ai_addr, dst->ai_addrlen) < 0) {
        printf("connect: %s\n", strerror(errno));
        return 1;
    }
    freeaddrinfo(dst);
    if (src != NULL)
        freeaddrinfo(src);

connected:
    slurp(GREETING);
    while (!eof && fgets(line, sizeof(line), stdin) != NULL) {
        char *arg;

        line[strcspn(line, "\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#')
            continue;
        arg = line[1] == ' ' ? line + 2 : line + 1;
        switch (line[0]) {
        case 'L':
            printf("> %s\n", arg);
            fflush(stdout);
            send_all(arg, strlen(arg));
            send_all("\r\n", 2);
            slurp(FIRST_WAIT);
            break;
        case 'B':
            printf("> (bytes) %s\n", arg);
            fflush(stdout);
            send_all(arg, unescape(arg));
            slurp(FIRST_WAIT);
            break;
        case 'W':
            printf("  (wait %s)\n", arg);
            slurp((long)(atof(arg) * 1000));
            break;
        case 'H':
            printf("> (hold %s more)\n", arg);
            fflush(stdout);
            hold(atoi(arg));
            break;
        default:
            printf("bad script line: %s\n", line);
            return 1;
        }
    }
    close(sock);
    return 0;

usage:
    fprintf(stderr,
            "usage: wire [-h address] [-s source-address] port <script\n"
            "       wire -u directory port <script\n");
    return 1;
}
