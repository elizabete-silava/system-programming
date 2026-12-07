/*
 * net.h - TCP connections between chat programs and the frame format.
 */
#ifndef NET_H
#define NET_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#include "protocol.h"

struct conn {
    int fd;                       /* -1 = slot is free                      */
    int outgoing;                 /* 1 = we called connect(), 0 = accept()  */
    int hello_done;               /* 1 = HELLO received, name is valid      */
    uint32_t peer_id;
    char name[NAME_MAX_LEN + 1];
    uint8_t rbuf[FRAME_HEADER_LEN + MAX_PAYLOAD]; /* bytes not yet parsed   */
    size_t rlen;

    /* file being received on this connection */
    FILE *rx_fp;                  /* NULL = no file in progress             */
    unsigned long long rx_left;   /* bytes still expected                   */
    unsigned long long rx_size;   /* total size                             */
    char rx_path[FILE_NAME_MAX + NAME_MAX_LEN + 32];
};

/* Create a listening TCP socket on a free port; port is returned in *port. */
int tcp_listen(uint16_t *port);

/* Connect to ip:port. Returns fd or -1. */
int tcp_connect(struct in_addr ip, uint16_t port);

/* Encrypt payload and send one frame. Returns 0 or -1. */
int send_frame(int fd, uint8_t type, const void *payload, size_t len,
               const uint8_t key[32]);

/* recv() whatever bytes are waiting into c->rbuf. Returns recv() result. */
ssize_t conn_fill(struct conn *c);

/* Take one complete frame out of c->rbuf and decrypt it into out.
 * Returns 1 = frame ready, 0 = need more bytes, -1 = invalid frame. */
int conn_next_frame(struct conn *c, const uint8_t key[32],
                    uint8_t *type, uint8_t *out, size_t *outlen);

#endif
