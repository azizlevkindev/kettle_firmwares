#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "6.0.0-X25519"

static uint8_t private_key[32];
static uint8_t public_key[32];
static uint8_t shared_secret[32];

void init_device(void) {
    x25519_generate_keypair(private_key, public_key);
    kettle_init();
}

int establish_shared_secret(uint8_t* peer_public_key) {
    x25519_compute_shared_secret(private_key, peer_public_key, shared_secret);
    return 1;
}

void process_encrypted_command(uint8_t* encrypted, uint16_t len) {
    uint8_t decrypted[256];
    
    for (uint16_t i = 0; i < len && i < 256; i++) {
        decrypted[i] = encrypted[i] ^ shared_secret[i % 32];
    }
    
    uint8_t cmd_type = decrypted[0];
    uint16_t temp = (decrypted[1] << 8) | decrypted[2];
    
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
}

int main(void) {
    init_device();
    uint8_t session_established = 0;
    
    while(1) {
        uint8_t buffer[256];
        uint16_t received = receive_data(buffer, 256);
        
        if (received > 0) {
            if (!session_established && received == 32) {
                session_established = establish_shared_secret(buffer);
            } else if (session_established) {
                process_encrypted_command(buffer, received);
            }
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
