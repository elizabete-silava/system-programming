/*
 * main.c - the chat program: one thread, one poll() event loop.
 *
 * poll() watches at the same time:
 *   - every open TCP chat connection    (incoming messages)
 *   - the UDP discovery socket          (announcements of other programs)
 *   - the TCP listening socket          (someone connects to us)
 *   - the keyboard (stdin)              (user types a command or message)
 * and wakes up at least every 500 ms so we can broadcast our announcement.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "crypto.h"
#include "discovery.h"
#include "net.h"
#include "protocol.h"

#define DEFAULT_PASSPHRASE "rbs-p2p-chat"

static char my_name[NAME_MAX_LEN + 1];
static uint32_t my_id;
static uint16_t my_port;
static uint8_t key[32];
static struct peer_info peers[MAX_PEERS];
static struct conn conns[MAX_CONNS];

/* ------------------------------------------------------------------ */
/*  connection table                                                   */
/* ------------------------------------------------------------------ */

static struct conn *conn_alloc(int fd, int outgoing, uint32_t peer_id)
{
    for (int i = 0; i < MAX_CONNS; i++) {
        if (conns[i].fd < 0) {
            struct conn *c = &conns[i];
            c->fd = fd;
            c->outgoing = outgoing;
            c->hello_done = 0;
            c->peer_id = peer_id;
            c->name[0] = '\0';
            c->rlen = 0;
            c->rx_fp = NULL;
            return c;
        }
    }
    return NULL;
}

/* another live, greeted connection to the same peer? */
static int has_other_conn(struct conn *c)
{
    for (int i = 0; i < MAX_CONNS; i++)
        if (&conns[i] != c && conns[i].fd >= 0 && conns[i].hello_done &&
            conns[i].peer_id == c->peer_id)
            return 1;
    return 0;
}

static void conn_close(struct conn *c, int announce)
{
    if (c->fd < 0)
        return;
    close(c->fd);
    c->fd = -1;
    if (c->rx_fp) {                        /* connection lost mid-file */
        fclose(c->rx_fp);
        c->rx_fp = NULL;
        printf("*** file %s is incomplete (%llu bytes missing)\n",
               c->rx_path, c->rx_left);
    }
    if (announce && c->hello_done && !has_other_conn(c))
        printf("*** %s left the chat\n", c->name);
}

static int is_connected(uint32_t peer_id)
{
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].fd >= 0 && conns[i].peer_id == peer_id)
            return 1;
    return 0;
}

static int send_hello(struct conn *c)
{
    char p[64];
    int n = snprintf(p, sizeof p, "%u %s", (unsigned)my_id, my_name);
    return send_frame(c->fd, FRAME_HELLO, p, (size_t)n, key);
}

/* ------------------------------------------------------------------ */
/*  connecting                                                         */
/* ------------------------------------------------------------------ */

static void connect_to(struct peer_info *p)
{
    if (is_connected(p->id)) {
        printf("*** already connected to %s\n", p->name);
        return;
    }
    printf("*** connecting to %s at %s:%u ...\n", p->name,
           inet_ntoa(p->addr), (unsigned)p->port);

    int fd = tcp_connect(p->addr, p->port);
    if (fd < 0) {
        perror("connect");
        return;
    }
    struct conn *c = conn_alloc(fd, 1, p->id);
    if (!c) {
        printf("*** too many connections\n");
        close(fd);
        return;
    }
    if (send_hello(c) < 0)
        conn_close(c, 0);
}

static void accept_incoming(int lfd)
{
    struct sockaddr_in from;
    socklen_t len = sizeof from;
    int fd = accept(lfd, (struct sockaddr *)&from, &len);
    if (fd < 0)
        return;

    struct conn *c = conn_alloc(fd, 0, 0); /* peer id comes with HELLO */
    if (!c) {
        close(fd);
        return;
    }
    if (send_hello(c) < 0)
        conn_close(c, 0);
}

/* ------------------------------------------------------------------ */
/*  incoming frames                                                    */
/* ------------------------------------------------------------------ */

static void handle_hello(struct conn *c, const char *payload)
{
    unsigned id;
    char name[NAME_MAX_LEN + 1];

    if (sscanf(payload, "%u %32s", &id, name) != 2) {
        printf("*** handshake failed - does the other side use the same -k key?\n");
        conn_close(c, 0);
        return;
    }
    c->peer_id = id;
    snprintf(c->name, sizeof c->name, "%s", name);

    /* If both users ran /connect at the same moment there are now two
     * TCP connections between the same pair. Both programs keep the one
     * opened by the program with the smaller id, so they agree. */
    for (int i = 0; i < MAX_CONNS; i++) {
        struct conn *e = &conns[i];
        if (e == c || e->fd < 0 || e->peer_id != id)
            continue;
        uint32_t opener_c = c->outgoing ? my_id : id;
        uint32_t opener_e = e->outgoing ? my_id : id;
        if (opener_c == opener_e || opener_e < opener_c) {
            conn_close(c, 0);              /* keep the old one */
            return;
        }
        int was_greeted = e->hello_done;
        conn_close(e, 0);                  /* keep the new one */
        c->hello_done = 1;
        if (!was_greeted)
            printf("*** %s joined the chat\n", c->name);
        return;
    }

    c->hello_done = 1;
    printf("*** %s joined the chat\n", c->name);
}

/* ------------------------------------------------------------------ */
/*  receiving files                                                    */
/* ------------------------------------------------------------------ */

static void file_finish(struct conn *c)
{
    fclose(c->rx_fp);
    c->rx_fp = NULL;
    printf("*** received file from %s: %s (%llu bytes)\n",
           c->name, c->rx_path, c->rx_size);
}

/* FILE_START payload: "<size> <file name>" */
static void handle_file_start(struct conn *c, const char *payload)
{
    unsigned long long size;
    char name[FILE_NAME_MAX + 1];

    if (c->rx_fp)                          /* previous file never finished */
        fclose(c->rx_fp);
    c->rx_fp = NULL;

    if (sscanf(payload, "%llu %200[^\n]", &size, name) != 2)
        return;
    /* never trust a file name from the network: no folders, no ".." */
    if (strchr(name, '/') || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        printf("*** rejected file with bad name from %s\n", c->name);
        return;
    }

    char dir[NAME_MAX_LEN + 16];
    snprintf(dir, sizeof dir, "received-%s", my_name);
    mkdir(dir, 0755);                      /* fails harmlessly if it exists */
    snprintf(c->rx_path, sizeof c->rx_path, "%s/%s", dir, name);

    c->rx_fp = fopen(c->rx_path, "wb");
    if (!c->rx_fp) {
        perror(c->rx_path);
        return;
    }
    c->rx_size = size;
    c->rx_left = size;
    printf("*** %s is sending you %s (%llu bytes) ...\n", c->name, name, size);
    if (size == 0)
        file_finish(c);
}

static void handle_file_data(struct conn *c, const char *data, size_t len)
{
    if (!c->rx_fp)
        return;                            /* no FILE_START before - ignore */
    if (len > c->rx_left)
        len = (size_t)c->rx_left;
    fwrite(data, 1, len, c->rx_fp);
    c->rx_left -= len;
    if (c->rx_left == 0)
        file_finish(c);
}

static void handle_conn(struct conn *c)
{
    ssize_t r = conn_fill(c);
    if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
        conn_close(c, 1);                  /* peer closed or error */
        return;
    }

    uint8_t type;
    char payload[MAX_PAYLOAD + 1];
    size_t len;
    int k;
    while ((k = conn_next_frame(c, key, &type, (uint8_t *)payload, &len)) == 1) {
        payload[len] = '\0';
        if (type == FRAME_HELLO) {
            handle_hello(c, payload);
            if (c->fd < 0)
                return;
        } else if (!c->hello_done) {
            continue;                      /* nothing allowed before HELLO */
        } else if (type == FRAME_TEXT) {
            printf("[%s] %s\n", c->name, payload);
        } else if (type == FRAME_FILE_START) {
            handle_file_start(c, payload);
        } else if (type == FRAME_FILE_DATA) {
            handle_file_data(c, payload, len);
        }
    }
    if (k < 0) {
        printf("*** bad frame from %s, closing\n", c->hello_done ? c->name : "peer");
        conn_close(c, 1);
    }
}

/* ------------------------------------------------------------------ */
/*  keyboard                                                           */
/* ------------------------------------------------------------------ */

static void send_text_to_all(const char *text)
{
    int sent = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        struct conn *c = &conns[i];
        if (c->fd < 0 || !c->hello_done)
            continue;
        if (send_frame(c->fd, FRAME_TEXT, text, strlen(text), key) < 0)
            conn_close(c, 1);
        else
            sent++;
    }
    if (sent == 0)
        printf("*** nobody is connected. Use /list and /connect <n>\n");
}

/* /send <path>: send a file to everyone in the chat room */
static void cmd_send(const char *path)
{
    struct stat st;
    if (stat(path, &st) < 0 || !S_ISREG(st.st_mode)) {
        printf("*** cannot send '%s': not a readable file\n", path);
        return;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return;
    }

    const char *base = strrchr(path, '/');  /* send only the file name */
    base = base ? base + 1 : path;
    if (strlen(base) > FILE_NAME_MAX) {
        printf("*** file name too long\n");
        fclose(f);
        return;
    }

    /* 1. announce the file to every connected user */
    char hdr[FILE_NAME_MAX + 32];
    int n = snprintf(hdr, sizeof hdr, "%llu %s",
                     (unsigned long long)st.st_size, base);
    int receivers = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        struct conn *c = &conns[i];
        if (c->fd < 0 || !c->hello_done)
            continue;
        if (send_frame(c->fd, FRAME_FILE_START, hdr, (size_t)n, key) < 0)
            conn_close(c, 1);
        else
            receivers++;
    }
    if (receivers == 0) {
        printf("*** nobody is connected. Use /list and /connect <n>\n");
        fclose(f);
        return;
    }

    /* 2. send the content in pieces of MAX_PAYLOAD bytes */
    uint8_t chunk[MAX_PAYLOAD];
    size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, f)) > 0) {
        for (int i = 0; i < MAX_CONNS; i++) {
            struct conn *c = &conns[i];
            if (c->fd < 0 || !c->hello_done)
                continue;
            if (send_frame(c->fd, FRAME_FILE_DATA, chunk, got, key) < 0)
                conn_close(c, 1);
        }
    }
    fclose(f);
    printf("*** sent %s (%llu bytes) to %d user(s)\n", base,
           (unsigned long long)st.st_size, receivers);
}

static void cmd_list(void)
{
    int any = 0;
    printf("Online users:\n");
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peers[i].used)
            continue;
        any = 1;
        printf("  %d) %-12s %s:%u %s\n", i + 1, peers[i].name,
               inet_ntoa(peers[i].addr), (unsigned)peers[i].port,
               is_connected(peers[i].id) ? "[connected]" : "");
    }
    if (!any)
        printf("  (nobody found yet - wait a few seconds)\n");
}

static void cmd_who(void)
{
    int any = 0;
    printf("In the chat room with you:\n");
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].fd >= 0 && conns[i].hello_done) {
            printf("  %s\n", conns[i].name);
            any = 1;
        }
    if (!any)
        printf("  (nobody)\n");
}

static void cmd_connect(const char *arg)
{
    /* argument is either the number from /list or the user name */
    char *end;
    long n = strtol(arg, &end, 10);
    if (*arg && *end == '\0') {
        if (n >= 1 && n <= MAX_PEERS && peers[n - 1].used) {
            connect_to(&peers[n - 1]);
            return;
        }
    } else {
        for (int i = 0; i < MAX_PEERS; i++)
            if (peers[i].used && strcmp(peers[i].name, arg) == 0) {
                connect_to(&peers[i]);
                return;
            }
    }
    printf("*** no such user: %s (see /list)\n", arg);
}

static void cmd_all(void)
{
    for (int i = 0; i < MAX_PEERS; i++)
        if (peers[i].used && !is_connected(peers[i].id))
            connect_to(&peers[i]);
}

static void print_help(void)
{
    printf("Commands:\n"
           "  /list           show users found on the network\n"
           "  /connect <n>    connect to user number n (or by name)\n"
           "  /all            connect to everyone found (group chat)\n"
           "  /who            show who is in your chat room\n"
           "  /send <file>    send a file to everyone in your chat room\n"
           "  /help           this help\n"
           "  /quit           exit\n"
           "Anything else is sent as a message to everyone you are connected to.\n");
}

/* returns 1 if the user wants to quit */
static int handle_line(char *line)
{
    size_t l = strlen(line);
    while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == ' '))
        line[--l] = '\0';
    if (l == 0)
        return 0;

    if (strcmp(line, "/quit") == 0)
        return 1;
    if (strcmp(line, "/list") == 0)
        cmd_list();
    else if (strcmp(line, "/who") == 0)
        cmd_who();
    else if (strcmp(line, "/all") == 0)
        cmd_all();
    else if (strcmp(line, "/help") == 0)
        print_help();
    else if (strncmp(line, "/connect ", 9) == 0)
        cmd_connect(line + 9);
    else if (strncmp(line, "/send ", 6) == 0)
        cmd_send(line + 6);
    else if (line[0] == '/')
        printf("*** unknown command, try /help\n");
    else
        send_text_to_all(line);
    return 0;
}

/* read keyboard input and split it into lines; returns 1 to quit */
static int handle_stdin(void)
{
    static char buf[MAX_PAYLOAD];
    static size_t len = 0;

    ssize_t n = read(STDIN_FILENO, buf + len, sizeof buf - 1 - len);
    if (n <= 0)
        return 1;                      /* Ctrl+D */
    len += (size_t)n;

    char *nl;
    while ((nl = memchr(buf, '\n', len)) != NULL) {
        *nl = '\0';
        if (handle_line(buf))
            return 1;
        size_t used = (size_t)(nl - buf) + 1;
        memmove(buf, buf + used, len - used);
        len -= used;
    }
    if (len == sizeof buf - 1) {       /* very long line without Enter */
        buf[len] = '\0';
        len = 0;
        return handle_line(buf);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/*  main                                                               */
/* ------------------------------------------------------------------ */

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s <name> [-k passphrase] [-b broadcast_ip]\n"
            "  name          your nickname, no spaces, max %d chars\n"
            "  -k passphrase encryption key, must be the same for all users\n"
            "  -b ip         broadcast address (default 255.255.255.255)\n",
            prog, NAME_MAX_LEN);
    exit(1);
}

int main(int argc, char **argv)
{
    const char *pass = DEFAULT_PASSPHRASE;
    struct in_addr bcast;
    bcast.s_addr = htonl(INADDR_BROADCAST);

    if (argc < 2 || argv[1][0] == '-')
        usage(argv[0]);
    if (strlen(argv[1]) > NAME_MAX_LEN)
        usage(argv[0]);
    snprintf(my_name, sizeof my_name, "%s", argv[1]);

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
            pass = argv[++i];
        else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc) {
            if (inet_pton(AF_INET, argv[++i], &bcast) != 1)
                usage(argv[0]);
        } else
            usage(argv[0]);
    }

    signal(SIGPIPE, SIG_IGN);  /* writing to a closed socket must not kill us */
    crypto_key_from_pass(pass, key);
    crypto_random(&my_id, sizeof my_id);
    for (int i = 0; i < MAX_CONNS; i++)
        conns[i].fd = -1;

    int lfd = tcp_listen(&my_port);
    if (lfd < 0) {
        perror("tcp_listen");
        return 1;
    }
    int ufd = discovery_open();
    if (ufd < 0) {
        perror("discovery_open");
        return 1;
    }

    printf("P2P chat - you are '%s', listening on TCP port %u\n",
           my_name, (unsigned)my_port);
    printf("Looking for other users on UDP port %d ...\n", DISCOVERY_PORT);
    print_help();

    time_t last_announce = 0;
    for (;;) {
        time_t now = time(NULL);
        if (now - last_announce >= ANNOUNCE_INTERVAL_SEC) {
            discovery_announce(ufd, bcast, my_id, my_port, my_name);
            discovery_expire(peers, MAX_PEERS, now);
            last_announce = now;
        }

        /* build the list of file descriptors to watch */
        struct pollfd pfd[3 + MAX_CONNS];
        struct conn *owner[3 + MAX_CONNS];
        int n = 0;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (conns[i].fd >= 0) {
                pfd[n].fd = conns[i].fd;
                pfd[n].events = POLLIN;
                owner[n++] = &conns[i];
            }
        }
        int nconn = n;
        pfd[n].fd = ufd;          pfd[n++].events = POLLIN;   /* nconn + 0 */
        pfd[n].fd = lfd;          pfd[n++].events = POLLIN;   /* nconn + 1 */
        pfd[n].fd = STDIN_FILENO; pfd[n++].events = POLLIN;   /* nconn + 2 */

        if (poll(pfd, (nfds_t)n, 500) < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            break;
        }

        /* 1. chat connections */
        for (int i = 0; i < nconn; i++)
            if (pfd[i].revents && owner[i]->fd == pfd[i].fd)
                handle_conn(owner[i]);

        /* 2. discovery packets */
        if (pfd[nconn].revents & POLLIN) {
            struct peer_info *p = discovery_receive(ufd, my_id, peers, MAX_PEERS);
            if (p)
                printf("[discovery] found %s at %s:%u  (type /list)\n",
                       p->name, inet_ntoa(p->addr), (unsigned)p->port);
        }

        /* 3. somebody connects to us */
        if (pfd[nconn + 1].revents & POLLIN)
            accept_incoming(lfd);

        /* 4. keyboard */
        if (pfd[nconn + 2].revents && handle_stdin())
            break;
    }

    for (int i = 0; i < MAX_CONNS; i++)
        conn_close(&conns[i], 0);
    close(lfd);
    close(ufd);
    printf("bye\n");
    return 0;
}
