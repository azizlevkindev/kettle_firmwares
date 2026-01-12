#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

void generate_secret_key(uint8_t* key);
void hmac_sha256_compute(uint8_t* key, uint16_t key_len, uint8_t* data, uint16_t data_len, uint8_t* hmac);

#endif
