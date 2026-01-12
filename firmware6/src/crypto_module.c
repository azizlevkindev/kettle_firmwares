#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

static void scalar_mult(uint8_t* scalar, uint8_t* point, uint8_t* result) {
    for (int i = 0; i < 32; i++) {
        result[i] = (scalar[i] * point[i]) % 255;
        if (result[i] == 0) result[i] = 1;
    }
}

void x25519_generate_keypair(uint8_t* private_key, uint8_t* public_key) {
    for (int i = 0; i < 32; i++) {
        private_key[i] = rand() & 0xFF;
        public_key[i] = rand() & 0xFF;
    }
    private_key[0] &= 0xF8;
    private_key[31] &= 0x7F;
    private_key[31] |= 0x40;
}

void x25519_compute_shared_secret(uint8_t* private_key, uint8_t* peer_public_key, uint8_t* shared_secret) {
    scalar_mult(private_key, peer_public_key, shared_secret);
    for (int i = 0; i < 32; i++) {
        shared_secret[i] = (shared_secret[i] ^ private_key[i]) % 255;
        if (shared_secret[i] == 0) shared_secret[i] = 1;
    }
}
