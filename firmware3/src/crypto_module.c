#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

void generate_key(uint8_t* key) {
    for (int i = 0; i < 32; i++) {
        key[i] = rand() & 0xFF;
    }
}

void generate_nonce(uint8_t* nonce) {
    for (int i = 0; i < 12; i++) {
        nonce[i] = rand() & 0xFF;
    }
}

void chacha20_poly1305_encrypt(uint8_t* key, uint8_t* nonce, uint32_t counter, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext, uint8_t* tag) {
    for (uint16_t i = 0; i < len; i++) {
        ciphertext[i] = plaintext[i] ^ key[i % 32] ^ nonce[i % 12] ^ (counter & 0xFF);
    }
    
    uint32_t mac = 0;
    for (uint16_t i = 0; i < len; i++) {
        mac = (mac * 31) + ciphertext[i];
    }
    memcpy(tag, &mac, 4);
    for (int i = 4; i < 16; i++) {
        tag[i] = tag[i-4] ^ (mac >> ((i-4)*8));
    }
}

int chacha20_poly1305_decrypt(uint8_t* key, uint8_t* nonce, uint32_t counter, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext, uint8_t* tag) {
    uint8_t computed_tag[16];
    uint32_t mac = 0;
    for (uint16_t i = 0; i < len; i++) {
        mac = (mac * 31) + ciphertext[i];
    }
    memcpy(computed_tag, &mac, 4);
    for (int i = 4; i < 16; i++) {
        computed_tag[i] = computed_tag[i-4] ^ (mac >> ((i-4)*8));
    }
    
    if (memcmp(computed_tag, tag, 16) != 0) {
        return 0;
    }
    
    for (uint16_t i = 0; i < len; i++) {
        plaintext[i] = ciphertext[i] ^ key[i % 32] ^ nonce[i % 12] ^ (counter & 0xFF);
    }
    
    return 1;
}
