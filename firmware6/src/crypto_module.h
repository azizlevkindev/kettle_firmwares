#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stdint.h>

void x25519_generate_keypair(uint8_t* private_key, uint8_t* public_key);
void x25519_compute_shared_secret(uint8_t* private_key, uint8_t* peer_public_key, uint8_t* shared_secret);

#endif
