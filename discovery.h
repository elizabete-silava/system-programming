/*
 * discovery.h - finding other chat programs with UDP broadcast.
 */
#ifndef DISCOVERY_H
#define DISCOVERY_H

#include <netinet/in.h>
#include <stdint.h>
#include <time.h>

#include "protocol.h"

struct peer_info {
    int used;                     /* 1 = slot holds a peer          */
    uint32_t id;                  /* random id the peer picked      */
    char name[NAME_MAX_LEN + 1];
    struct in_addr addr;          /* IP the announcement came from  */
    uint16_t port;                /* peer's TCP listening port      */
    time_t last_seen;
};

/* Open the UDP socket bound to DISCOVERY_PORT. Returns fd or -1. */
int discovery_open(void);

/* Broadcast "P2PCHAT1 <id> <port> <name>" to bcast:DISCOVERY_PORT. */
void discovery_announce(int fd, struct in_addr bcast, uint32_t my_id,
                        uint16_t tcp_port, const char *name);

/* Read one packet and update the table.
 * Returns pointer to the peer if it is NEW, otherwise NULL. */
struct peer_info *discovery_receive(int fd, uint32_t my_id,
                                    struct peer_info *peers, int max);

/* Remove peers not heard from for PEER_TIMEOUT_SEC. */
void discovery_expire(struct peer_info *peers, int max, time_t now);

#endif
