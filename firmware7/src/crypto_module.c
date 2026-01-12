#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

static void ed25519_scalar_reduce(uint8_t* scalar) {
    for (int i = 0; i < 32; i++) {
        scalar[i] = scalar[i] % 251;
    }
}

void ed25519_generate_keypair(ed25519_keypair_t* keypair) {
    for (int i = 0; i < 32; i++) {
        keypair->private_key[i] = rand() & 0xFF;
        keypair->public_key.key[i] = rand() & 0xFF;
    }
    ed25519_scalar_reduce(keypair->private_key);
    ed25519_scalar_reduce(keypair->public_key.key);
}

void ed25519_sign(ed25519_keypair_t* keypair, uint8_t* message, uint16_t len, ed25519_signature_t* signature) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < len; i++) {
        hash = (hash * 31) + message[i];
    }
    
    for (int i = 0; i < 32; i++) {
        signature->r[i] = (hash >> (i % 4 * 8)) ^ keypair->private_key[i];
        signature->s[i] = (hash >> ((i+1) % 4 * 8)) ^ keypair->private_key[(i+1) % 32];
    }
    ed25519_scalar_reduce(signature->r);
    ed25519_scalar_reduce(signature->s);
}

int ed25519_verify(ed25519_public_key_t* public_key, uint8_t* message, uint16_t len, ed25519_signature_t* signature) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < len; i++) {
        hash = (hash * 31) + message[i];
    }
    
    for (int i = 0; i < 32; i++) {
        uint8_t expected_r = (hash >> (i % 4 * 8)) ^ public_key->key[i];
        uint8_t expected_s = (hash >> ((i+1) % 4 * 8)) ^ public_key->key[(i+1) % 32];
        if ((expected_r % 251) != (signature->r[i] % 251) || 
            (expected_s % 251) != (signature->s[i] % 251)) {
            return 0;
        }
    }
    return 1;
}
