/*
 * net.c - TCP sockets and building / parsing message frames.
 */
#include "net.h"
#include "crypto.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int tcp_listen(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(0);               /* 0 = let the kernel pick a port */
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, 8) < 0) {
        close(fd);
        return -1;
    }

    socklen_t len = sizeof a;            /* ask which port we got */
    getsockname(fd, (struct sockaddr *)&a, &len);
    *port = ntohs(a.sin_port);
    return fd;
}

int tcp_connect(struct in_addr ip, uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr = ip;
    a.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* send() may write only part of the buffer - loop until all is sent */
static int send_all(int fd, const uint8_t *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

int send_frame(int fd, uint8_t type, const void *payload, size_t len,
               const uint8_t key[32])
{
    uint8_t frame[FRAME_HEADER_LEN + MAX_PAYLOAD];
    if (len > MAX_PAYLOAD)
        return -1;

    uint32_t netlen = htonl((uint32_t)len);
    frame[FRAME_TYPE_OFF] = type;
    memcpy(frame + FRAME_LEN_OFF, &netlen, 4);
    crypto_random(frame + FRAME_NONCE_OFF, NONCE_LEN);   /* fresh nonce   */
    memcpy(frame + FRAME_DATA_OFF, payload, len);
    chacha20_xor(key, frame + FRAME_NONCE_OFF, 1,         /* encrypt       */
                 frame + FRAME_DATA_OFF, len);

    return send_all(fd, frame, FRAME_HEADER_LEN + len);
}

ssize_t conn_fill(struct conn *c)
{
    size_t space = sizeof c->rbuf - c->rlen;
    ssize_t n = recv(c->fd, c->rbuf + c->rlen, space, MSG_DONTWAIT);
    if (n > 0)
        c->rlen += (size_t)n;
    return n;
}

int conn_next_frame(struct conn *c, const uint8_t key[32],
                    uint8_t *type, uint8_t *out, size_t *outlen)
{
    if (c->rlen < FRAME_HEADER_LEN)
        return 0;                                  /* header incomplete */

    uint32_t netlen;
    memcpy(&netlen, c->rbuf + FRAME_LEN_OFF, 4);
    size_t len = ntohl(netlen);
    if (len > MAX_PAYLOAD)
        return -1;                                 /* garbage           */
    if (c->rlen < FRAME_HEADER_LEN + len)
        return 0;                                  /* payload incomplete */

    *type = c->rbuf[FRAME_TYPE_OFF];
    memcpy(out, c->rbuf + FRAME_DATA_OFF, len);
    chacha20_xor(key, c->rbuf + FRAME_NONCE_OFF, 1, out, len); /* decrypt */
    *outlen = len;

    /* remove this frame from the buffer, keep whatever follows it */
    size_t used = FRAME_HEADER_LEN + len;
    memmove(c->rbuf, c->rbuf + used, c->rlen - used);
    c->rlen -= used;
    return 1;
}
