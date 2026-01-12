#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

void generate_key(uint8_t* key);
void generate_nonce(uint8_t* nonce);
void chacha20_poly1305_encrypt(uint8_t* key, uint8_t* nonce, uint32_t counter, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext, uint8_t* tag);
int chacha20_poly1305_decrypt(uint8_t* key, uint8_t* nonce, uint32_t counter, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext, uint8_t* tag);

#endif
