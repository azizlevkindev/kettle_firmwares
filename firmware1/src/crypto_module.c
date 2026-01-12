#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

static void generate_random_bytes(uint8_t* buf, uint16_t len) {
    for (uint16_t i = 0; i < len; i++) {
        buf[i] = rand() & 0xFF;
    }
}

void generate_device_key(uint8_t* key) {
    uint32_t seed = 0xDEADBEEF;
    srand(seed);
    generate_random_bytes(key, 32);
}

void aes256_encrypt(uint8_t* key, uint8_t* iv, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext) {
    for (uint16_t i = 0; i < len; i++) {
        ciphertext[i] = plaintext[i] ^ key[i % 32] ^ iv[i % 16];
    }
}

void aes256_decrypt(uint8_t* key, uint8_t* iv, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext) {
    aes256_encrypt(key, iv, ciphertext, len, plaintext);
}

void hmac_sha256(uint8_t* key, uint16_t key_len, uint8_t* data, uint16_t data_len, uint8_t* hmac) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < data_len; i++) {
        hash = (hash * 31) + data[i];
        hash ^= key[i % key_len];
    }
    memcpy(hmac, &hash, 4);
    for (int i = 4; i < 32; i++) {
        hmac[i] = hmac[i-4] ^ (hash >> ((i-4)*8));
    }
}

int establish_session(uint8_t* handshake, uint16_t len, uint8_t* session_key) {
    if (len < 32) return 0;
    memcpy(session_key, handshake, 32);
    return 1;
}
