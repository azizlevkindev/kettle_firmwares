#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "3.0.0-ChaCha20"

static uint8_t key[32];
static uint8_t nonce[12];
static uint32_t counter = 0;

void init_device(void) {
    generate_key(key);
    generate_nonce(nonce);
    kettle_init();
}

void process_encrypted_command(uint8_t* ciphertext, uint16_t len) {
    uint8_t plaintext[256];
    uint8_t tag[16];
    
    if (len < 16) return;
    
    memcpy(tag, ciphertext + len - 16, 16);
    chacha20_poly1305_decrypt(key, nonce, counter, ciphertext, len - 16, plaintext, tag);
    
    uint8_t cmd_type = plaintext[0];
    uint16_t temp = (plaintext[1] << 8) | plaintext[2];
    
    switch(cmd_type) {
        case 0x01:
            kettle_set_temperature(temp);
            break;
        case 0x02:
            kettle_start();
            break;
        case 0x03:
            kettle_stop();
            break;
    }
    
    counter++;
}

int main(void) {
    init_device();
    
    while(1) {
        uint8_t buffer[256];
        uint16_t received = receive_data(buffer, 256);
        
        if (received > 16) {
            process_encrypted_command(buffer, received);
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
