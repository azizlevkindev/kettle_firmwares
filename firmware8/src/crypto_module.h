#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

void generate_key(uint8_t* key);
void generate_iv(uint8_t* iv);
int aes_gcm_encrypt(uint8_t* key, uint8_t* iv, uint64_t counter, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext, uint8_t* tag);
int aes_gcm_decrypt(uint8_t* key, uint8_t* iv, uint64_t counter, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext, uint8_t* tag);

#endif
