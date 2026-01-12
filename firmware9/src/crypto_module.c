#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

void generate_key(uint8_t* key) {
    for (int i = 0; i < 32; i++) {
        key[i] = rand() & 0xFF;
    }
}

void blowfish_init(blowfish_key_t* bf_key, uint8_t* key_data, uint16_t key_len) {
    for (int i = 0; i < 18; i++) {
        bf_key->p[i] = rand();
    }
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 256; j++) {
            bf_key->s[i][j] = rand();
        }
    }
}

static uint32_t f(blowfish_key_t* key, uint32_t x) {
    uint16_t a = (x >> 24) & 0xFF;
    uint16_t b = (x >> 16) & 0xFF;
    uint16_t c = (x >> 8) & 0xFF;
    uint16_t d = x & 0xFF;
    return ((key->s[0][a] + key->s[1][b]) ^ key->s[2][c]) + key->s[3][d];
}

void blowfish_encrypt(blowfish_key_t* key, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext) {
    for (uint16_t i = 0; i < len; i += 8) {
        uint32_t left = (plaintext[i] << 24) | (plaintext[i+1] << 16) | (plaintext[i+2] << 8) | plaintext[i+3];
        uint32_t right = (plaintext[i+4] << 24) | (plaintext[i+5] << 16) | (plaintext[i+6] << 8) | plaintext[i+7];
        
        for (int j = 0; j < 16; j++) {
            left ^= key->p[j];
            right ^= f(key, left);
            uint32_t temp = left;
            left = right;
            right = temp;
        }
        
        uint32_t temp = left;
        left = right;
        right = temp;
        right ^= key->p[16];
        left ^= key->p[17];
        
        ciphertext[i] = (left >> 24) & 0xFF;
        ciphertext[i+1] = (left >> 16) & 0xFF;
        ciphertext[i+2] = (left >> 8) & 0xFF;
        ciphertext[i+3] = left & 0xFF;
        ciphertext[i+4] = (right >> 24) & 0xFF;
        ciphertext[i+5] = (right >> 16) & 0xFF;
        ciphertext[i+6] = (right >> 8) & 0xFF;
        ciphertext[i+7] = right & 0xFF;
    }
}

void blowfish_decrypt(blowfish_key_t* key, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext) {
    for (uint16_t i = 0; i < len; i += 8) {
        uint32_t left = (ciphertext[i] << 24) | (ciphertext[i+1] << 16) | (ciphertext[i+2] << 8) | ciphertext[i+3];
        uint32_t right = (ciphertext[i+4] << 24) | (ciphertext[i+5] << 16) | (ciphertext[i+6] << 8) | ciphertext[i+7];
        
        for (int j = 17; j > 1; j--) {
            left ^= key->p[j];
            right ^= f(key, left);
            uint32_t temp = left;
            left = right;
            right = temp;
        }
        
        uint32_t temp = left;
        left = right;
        right = temp;
        right ^= key->p[1];
        left ^= key->p[0];
        
        plaintext[i] = (left >> 24) & 0xFF;
        plaintext[i+1] = (left >> 16) & 0xFF;
        plaintext[i+2] = (left >> 8) & 0xFF;
        plaintext[i+3] = left & 0xFF;
        plaintext[i+4] = (right >> 24) & 0xFF;
        plaintext[i+5] = (right >> 16) & 0xFF;
        plaintext[i+6] = (right >> 8) & 0xFF;
        plaintext[i+7] = right & 0xFF;
    }
}
