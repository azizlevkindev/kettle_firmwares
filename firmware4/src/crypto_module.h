#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

typedef struct {
    uint8_t n[256];
    uint8_t e[4];
} rsa_public_key_t;

typedef struct {
    rsa_public_key_t public_key;
    uint8_t d[256];
    uint8_t p[128];
    uint8_t q[128];
} rsa_keypair_t;

typedef struct {
    uint8_t signature[256];
} rsa_signature_t;

void rsa_generate_keypair(rsa_keypair_t* keypair, uint16_t key_size);
void rsa_sign(rsa_keypair_t* keypair, uint8_t* message, uint16_t len, rsa_signature_t* signature);
int rsa_verify_signature(rsa_public_key_t* public_key, uint8_t* message, uint16_t len, rsa_signature_t* signature);
void sha256(uint8_t* data, uint16_t len, uint8_t* hash);
void calculate_firmware_hash(uint8_t* hash);
void load_firmware_signature(rsa_signature_t* sig);

#endif
