/*
 * crypto.h - ChaCha20 stream cipher used to encrypt every TCP frame.
 */
#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Encrypt or decrypt buf in place (XOR with the ChaCha20 key stream). */
void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                  uint32_t counter, uint8_t *buf, size_t len);

/* Turn a text passphrase into a 32-byte key. Both users must use the same one. */
void crypto_key_from_pass(const char *pass, uint8_t key[32]);

/* Fill buf with random bytes from /dev/urandom. */
void crypto_random(void *buf, size_t len);

#endif
