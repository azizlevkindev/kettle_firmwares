#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "7.0.0-Ed25519"

static ed25519_keypair_t device_keys;

void init_device(void) {
    ed25519_generate_keypair(&device_keys);
    kettle_init();
}

int verify_command_signature(uint8_t* cmd, uint16_t cmd_len, ed25519_signature_t* sig) {
    return ed25519_verify(&device_keys.public_key, cmd, cmd_len, sig);
}

void process_signed_command(uint8_t* cmd, uint16_t len, ed25519_signature_t* sig) {
    if (!verify_command_signature(cmd, len, sig)) {
        return;
    }
    
    uint8_t cmd_type = cmd[0];
    uint16_t temp = (cmd[1] << 8) | cmd[2];
    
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
    
    while(1) {
        uint8_t buffer[256];
        uint16_t received = receive_data(buffer, 256);
        
        if (received > 64) {
            ed25519_signature_t sig;
            memcpy(&sig, buffer + received - 64, 64);
            process_signed_command(buffer, received - 64, &sig);
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
