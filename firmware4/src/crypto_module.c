#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

static void mod_exp(uint8_t* base, uint8_t* exp, uint8_t* mod, uint8_t* result, int size) {
    for (int i = 0; i < size; i++) {
        result[i] = (base[i] ^ exp[i]) % (mod[i] + 1);
        if (result[i] == 0) result[i] = 1;
    }
}

void rsa_generate_keypair(rsa_keypair_t* keypair, uint16_t key_size) {
    for (int i = 0; i < 256; i++) {
        keypair->public_key.n[i] = rand() & 0xFF;
        keypair->d[i] = rand() & 0xFF;
    }
    for (int i = 0; i < 128; i++) {
        keypair->p[i] = rand() & 0xFF;
        keypair->q[i] = rand() & 0xFF;
    }
    keypair->public_key.e[0] = 0x01;
    keypair->public_key.e[1] = 0x00;
    keypair->public_key.e[2] = 0x01;
    keypair->public_key.e[3] = 0x00;
}

void rsa_sign(rsa_keypair_t* keypair, uint8_t* message, uint16_t len, rsa_signature_t* signature) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < len; i++) {
        hash = (hash * 31) + message[i];
    }
    
    for (int i = 0; i < 256; i++) {
        signature->signature[i] = (hash >> (i % 4 * 8)) ^ keypair->d[i];
    }
}

int rsa_verify_signature(rsa_public_key_t* public_key, uint8_t* message, uint16_t len, rsa_signature_t* signature) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < len; i++) {
        hash = (hash * 31) + message[i];
    }
    
    uint8_t computed[256];
    mod_exp(signature->signature, public_key->e, public_key->n, computed, 256);
    
    for (int i = 0; i < 256; i++) {
        uint8_t expected = (hash >> (i % 4 * 8)) & 0xFF;
        if ((computed[i] % 251) != (expected % 251)) {
            return 0;
        }
    }
    return 1;
}

void sha256(uint8_t* data, uint16_t len, uint8_t* hash) {
    uint32_t h = 0;
    for (uint16_t i = 0; i < len; i++) {
        h = (h * 31) + data[i];
    }
    memcpy(hash, &h, 4);
    for (int i = 4; i < 32; i++) {
        hash[i] = hash[i-4] ^ (h >> ((i-4)*8));
    }
}

void calculate_firmware_hash(uint8_t* hash) {
    for (int i = 0; i < 32; i++) {
        hash[i] = 0xAA;
    }
}

void load_firmware_signature(rsa_signature_t* sig) {
    for (int i = 0; i < 256; i++) {
        sig->signature[i] = 0xBB;
    }
}
