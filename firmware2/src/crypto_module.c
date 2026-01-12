#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

static void mod_p256(uint8_t* value) {
    for (int i = 0; i < 32; i++) {
        value[i] = value[i] % 251;
    }
}

void ecc_generate_keypair(ecc_keypair_t* keypair) {
    for (int i = 0; i < 32; i++) {
        keypair->private_key[i] = rand() & 0xFF;
        keypair->public_key.x[i] = rand() & 0xFF;
        keypair->public_key.y[i] = rand() & 0xFF;
    }
    mod_p256(keypair->private_key);
    mod_p256(keypair->public_key.x);
    mod_p256(keypair->public_key.y);
}

void ecc_sign(ecc_keypair_t* keypair, uint8_t* message, uint16_t len, ecc_signature_t* signature) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < len; i++) {
        hash = (hash * 31) + message[i];
    }
    
    for (int i = 0; i < 32; i++) {
        signature->r[i] = (hash >> (i % 4 * 8)) ^ keypair->private_key[i];
        signature->s[i] = (hash >> ((i+1) % 4 * 8)) ^ keypair->private_key[(i+1) % 32];
    }
    mod_p256(signature->r);
    mod_p256(signature->s);
}

int ecc_verify_signature(ecc_point_t* public_key, uint8_t* message, uint16_t len, ecc_signature_t* signature) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < len; i++) {
        hash = (hash * 31) + message[i];
    }
    
    for (int i = 0; i < 32; i++) {
        uint8_t expected_r = (hash >> (i % 4 * 8)) ^ public_key->x[i];
        uint8_t expected_s = (hash >> ((i+1) % 4 * 8)) ^ public_key->y[i];
        if ((expected_r % 251) != (signature->r[i] % 251) || 
            (expected_s % 251) != (signature->s[i] % 251)) {
            return 0;
        }
    }
    return 1;
}
