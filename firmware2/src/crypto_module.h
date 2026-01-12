#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

typedef struct {
    uint8_t x[32];
    uint8_t y[32];
} ecc_point_t;

typedef struct {
    ecc_point_t public_key;
    uint8_t private_key[32];
} ecc_keypair_t;

typedef struct {
    uint8_t r[32];
    uint8_t s[32];
} ecc_signature_t;

void ecc_generate_keypair(ecc_keypair_t* keypair);
void ecc_sign(ecc_keypair_t* keypair, uint8_t* message, uint16_t len, ecc_signature_t* signature);
int ecc_verify_signature(ecc_point_t* public_key, uint8_t* message, uint16_t len, ecc_signature_t* signature);

#endif
