/*
 * crypto.c - ChaCha20 (RFC 8439) written from scratch, no libraries.
 *
 * ChaCha20 builds a 4x4 matrix of 32-bit words from a constant, the
 * 256-bit key, a block counter and a 96-bit nonce, scrambles it with
 * 20 rounds of add/rotate/xor, and outputs 64 bytes of key stream.
 * Encryption = plaintext XOR key stream; decryption is the same XOR.
 */
#include "crypto.h"

#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d)                                   \
    do {                                                 \
        a += b; d ^= a; d = ROTL(d, 16);                 \
        c += d; b ^= c; b = ROTL(b, 12);                 \
        a += b; d ^= a; d = ROTL(d, 8);                  \
        c += d; b ^= c; b = ROTL(b, 7);                  \
    } while (0)

static uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* One ChaCha20 block: 16 input words -> 64 bytes of key stream. */
static void chacha20_block(const uint32_t in[16], uint8_t out[64])
{
    uint32_t x[16];
    memcpy(x, in, sizeof x);

    for (int i = 0; i < 10; i++) {           /* 10 double rounds = 20 rounds */
        QR(x[0], x[4], x[8],  x[12]);         /* column rounds   */
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);         /* diagonal rounds */
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        out[4 * i + 0] = (uint8_t)(v);
        out[4 * i + 1] = (uint8_t)(v >> 8);
        out[4 * i + 2] = (uint8_t)(v >> 16);
        out[4 * i + 3] = (uint8_t)(v >> 24);
    }
}

void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                  uint32_t counter, uint8_t *buf, size_t len)
{
    uint32_t state[16];
    uint8_t stream[64];

    state[0] = 0x61707865; /* "expand 32-byte k" */
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for (int i = 0; i < 8; i++)
        state[4 + i] = load32_le(key + 4 * i);
    state[12] = counter;
    state[13] = load32_le(nonce + 0);
    state[14] = load32_le(nonce + 4);
    state[15] = load32_le(nonce + 8);

    while (len > 0) {
        size_t n = len < 64 ? len : 64;
        chacha20_block(state, stream);
        for (size_t i = 0; i < n; i++)
            buf[i] ^= stream[i];
        buf += n;
        len -= n;
        state[12]++; /* next block */
    }
}

void crypto_key_from_pass(const char *pass, uint8_t key[32])
{
    /* Fold the passphrase into 32 bytes, then encrypt 32 zero bytes with
     * that raw key so every key byte depends on the whole passphrase. */
    uint8_t raw[32] = {0};
    uint8_t nonce[12] = {0};
    size_t n = strlen(pass);

    for (size_t i = 0; i < n; i++)
        raw[i % 32] = (uint8_t)(raw[i % 32] * 31 + (uint8_t)pass[i]);

    memset(key, 0, 32);
    chacha20_xor(raw, nonce, 0, key, 32);
}

void crypto_random(void *buf, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t r = read(fd, buf, len);
        close(fd);
        if (r == (ssize_t)len)
            return;
    }
    /* fallback (should never happen on Linux) */
    uint8_t *p = buf;
    unsigned seed = (unsigned)time(NULL) ^ (unsigned)getpid();
    for (size_t i = 0; i < len; i++) {
        seed = seed * 1103515245u + 12345u;
        p[i] = (uint8_t)(seed >> 16);
    }
}
