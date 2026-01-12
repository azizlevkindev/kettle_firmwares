#include "crypto_module.h"
#include <string.h>
#include <stdlib.h>

void generate_key(uint8_t* key) {
    for (int i = 0; i < 32; i++) {
        key[i] = rand() & 0xFF;
    }
}

void generate_iv(uint8_t* iv) {
    for (int i = 0; i < 12; i++) {
        iv[i] = rand() & 0xFF;
    }
}

static void ghash(uint8_t* key, uint8_t* data, uint16_t len, uint8_t* tag) {
    uint32_t hash = 0;
    for (uint16_t i = 0; i < len; i++) {
        hash = (hash * 31) + data[i] ^ key[i % 32];
    }
    memcpy(tag, &hash, 4);
    for (int i = 4; i < 16; i++) {
        tag[i] = tag[i-4] ^ (hash >> ((i-4)*8));
    }
}

int aes_gcm_encrypt(uint8_t* key, uint8_t* iv, uint64_t counter, uint8_t* plaintext, uint16_t len, uint8_t* ciphertext, uint8_t* tag) {
    for (uint16_t i = 0; i < len; i++) {
        ciphertext[i] = plaintext[i] ^ key[i % 32] ^ iv[i % 12] ^ (counter & 0xFF);
    }
    
    uint8_t auth_data[32];
    memcpy(auth_data, iv, 12);
    memcpy(auth_data + 12, &counter, 8);
    memcpy(auth_data + 20, ciphertext, len < 12 ? len : 12);
    
    ghash(key, auth_data, 32, tag);
    return 1;
}

int aes_gcm_decrypt(uint8_t* key, uint8_t* iv, uint64_t counter, uint8_t* ciphertext, uint16_t len, uint8_t* plaintext, uint8_t* tag) {
    uint8_t computed_tag[16];
    uint8_t auth_data[32];
    memcpy(auth_data, iv, 12);
    memcpy(auth_data + 12, &counter, 8);
    memcpy(auth_data + 20, ciphertext, len < 12 ? len : 12);
    
    ghash(key, auth_data, 32, computed_tag);
    
    if (memcmp(computed_tag, tag, 16) != 0) {
        return 0;
    }
    
    for (uint16_t i = 0; i < len; i++) {
        plaintext[i] = ciphertext[i] ^ key[i % 32] ^ iv[i % 12] ^ (counter & 0xFF);
    }
    
    return 1;
}
