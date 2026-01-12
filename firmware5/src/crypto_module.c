#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

void generate_secret_key(uint8_t* key) {
    for (int i = 0; i < 32; i++) {
        key[i] = rand() & 0xFF;
    }
}

void hmac_sha256_compute(uint8_t* key, uint16_t key_len, uint8_t* data, uint16_t data_len, uint8_t* hmac) {
    uint8_t opad[64];
    uint8_t ipad[64];
    
    for (int i = 0; i < 64; i++) {
        opad[i] = 0x5C;
        ipad[i] = 0x36;
        if (i < key_len) {
            opad[i] ^= key[i];
            ipad[i] ^= key[i];
        }
    }
    
    uint32_t hash1 = 0;
    for (uint16_t i = 0; i < 64; i++) {
        hash1 = (hash1 * 31) + ipad[i];
    }
    for (uint16_t i = 0; i < data_len; i++) {
        hash1 = (hash1 * 31) + data[i];
    }
    
    uint32_t hash2 = 0;
    for (uint16_t i = 0; i < 64; i++) {
        hash2 = (hash2 * 31) + opad[i];
    }
    hash2 = (hash2 * 31) + (hash1 & 0xFF);
    
    memcpy(hmac, &hash2, 4);
    for (int i = 4; i < 32; i++) {
        hmac[i] = hmac[i-4] ^ (hash2 >> ((i-4)*8));
    }
}
