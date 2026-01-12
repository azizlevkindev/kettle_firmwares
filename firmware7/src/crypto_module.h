#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

typedef struct {
    uint8_t key[32];
} ed25519_public_key_t;

typedef struct {
    ed25519_public_key_t public_key;
    uint8_t private_key[32];
} ed25519_keypair_t;

typedef struct {
    uint8_t r[32];
    uint8_t s[32];
} ed25519_signature_t;

void ed25519_generate_keypair(ed25519_keypair_t* keypair);
void ed25519_sign(ed25519_keypair_t* keypair, uint8_t* message, uint16_t len, ed25519_signature_t* signature);
int ed25519_verify(ed25519_public_key_t* public_key, uint8_t* message, uint16_t len, ed25519_signature_t* signature);

#endif
