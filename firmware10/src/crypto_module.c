#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

void mixed_crypto_init(mixed_crypto_state_t* state) {
    for (int i = 0; i < 32; i++) {
        state->aes_key[i] = rand() & 0xFF;
        state->ed25519_public.key[i] = rand() & 0xFF;
    }
    for (int i = 0; i < 16; i++) {
        state->aes_iv[i] = rand() & 0xFF;
    }
}

void aes256_decrypt(uint8_t* key, uint8_t* iv, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext) {
    for (uint16_t i = 0; i < len; i++) {
        plaintext[i] = ciphertext[i] ^ key[i % 32] ^ iv[i % 16];
    }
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
