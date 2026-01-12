#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

typedef struct {
    uint8_t key[32];
} ed25519_public_key_t;

typedef struct {
    uint8_t r[32];
    uint8_t s[32];
} ed25519_signature_t;

typedef struct {
    uint8_t aes_key[32];
    uint8_t aes_iv[16];
    ed25519_public_key_t ed25519_public;
} mixed_crypto_state_t;

void mixed_crypto_init(mixed_crypto_state_t* state);
void aes256_decrypt(uint8_t* key, uint8_t* iv, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext);
int ed25519_verify(ed25519_public_key_t* public_key, uint8_t* message, uint16_t len, ed25519_signature_t* signature);

#endif
