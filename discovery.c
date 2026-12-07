/*
 * discovery.c - UDP broadcast discovery, no server needed.
 *
 * Every program binds a UDP socket to port 50000 (SO_REUSEADDR lets
 * several programs on one machine share the port) and every 2 seconds
 * broadcasts a small text packet with its id, name and TCP port.
 * Every program also reads these packets and keeps a table of peers.
 */
#include "discovery.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int discovery_open(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;

    int one = 1;
    /* allow two programs on the same machine to bind port 50000 */
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    /* allow sending to a broadcast address */
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(DISCOVERY_PORT);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void discovery_announce(int fd, struct in_addr bcast, uint32_t my_id,
                        uint16_t tcp_port, const char *name)
{
    char msg[128];
    int n = snprintf(msg, sizeof msg, "%s %u %u %s", DISCOVERY_MAGIC,
                     (unsigned)my_id, (unsigned)tcp_port, name);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_addr = bcast;
    dst.sin_port = htons(DISCOVERY_PORT);

    if (sendto(fd, msg, (size_t)n, 0, (struct sockaddr *)&dst, sizeof dst) < 0) {
        static int warned = 0; /* print the problem only once */
        if (!warned) {
            perror("discovery: sendto");
            warned = 1;
        }
    }
}

struct peer_info *discovery_receive(int fd, uint32_t my_id,
                                    struct peer_info *peers, int max)
{
    char buf[256];
    struct sockaddr_in from;
    socklen_t fromlen = sizeof from;

    ssize_t n = recvfrom(fd, buf, sizeof buf - 1, 0,
                         (struct sockaddr *)&from, &fromlen);
    if (n <= 0)
        return NULL;
    buf[n] = '\0';

    char magic[16], name[NAME_MAX_LEN + 1];
    unsigned id, port;
    if (sscanf(buf, "%15s %u %u %32s", magic, &id, &port, name) != 4)
        return NULL;                       /* not our packet        */
    if (strcmp(magic, DISCOVERY_MAGIC) != 0)
        return NULL;
    if (id == my_id)
        return NULL;                       /* our own announcement  */
    if (port == 0 || port > 65535)
        return NULL;

    /* already known? just refresh it */
    for (int i = 0; i < max; i++) {
        if (peers[i].used && peers[i].id == id) {
            peers[i].addr = from.sin_addr;
            peers[i].port = (uint16_t)port;
            peers[i].last_seen = time(NULL);
            return NULL;
        }
    }
    /* new peer: take a free slot */
    for (int i = 0; i < max; i++) {
        if (!peers[i].used) {
            peers[i].used = 1;
            peers[i].id = id;
            snprintf(peers[i].name, sizeof peers[i].name, "%s", name);
            peers[i].addr = from.sin_addr;
            peers[i].port = (uint16_t)port;
            peers[i].last_seen = time(NULL);
            return &peers[i];
        }
    }
    return NULL;                           /* table full */
}

void discovery_expire(struct peer_info *peers, int max, time_t now)
{
    for (int i = 0; i < max; i++) {
        if (peers[i].used && now - peers[i].last_seen > PEER_TIMEOUT_SEC) {
            printf("[discovery] %s went offline\n", peers[i].name);
            peers[i].used = 0;
        }
    }
}
