#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

typedef struct {
    uint32_t p[18];
    uint32_t s[4][256];
} blowfish_key_t;

void generate_key(uint8_t* key);
void blowfish_init(blowfish_key_t* key, uint8_t* key_data, uint16_t key_len);
void blowfish_encrypt(blowfish_key_t* key, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext);
void blowfish_decrypt(blowfish_key_t* key, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext);

#endif
