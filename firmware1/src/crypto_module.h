#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

void generate_device_key(uint8_t* key);
void aes256_encrypt(uint8_t* key, uint8_t* iv, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext);
void aes256_decrypt(uint8_t* key, uint8_t* iv, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext);
void hmac_sha256(uint8_t* key, uint16_t key_len, uint8_t* data, uint16_t data_len, uint8_t* hmac);
int establish_session(uint8_t* handshake, uint16_t len, uint8_t* session_key);

#endif
