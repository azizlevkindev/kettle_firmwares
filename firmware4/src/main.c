#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "4.0.0-RSA2048"

static rsa_keypair_t device_keys;
static uint8_t firmware_signed = 0;

void init_device(void) {
    rsa_generate_keypair(&device_keys, 2048);
    verify_firmware_signature();
    kettle_init();
}

void verify_firmware_signature(void) {
    uint8_t firmware_hash[32];
    calculate_firmware_hash(firmware_hash);
    
    rsa_signature_t sig;
    load_firmware_signature(&sig);
    
    if (rsa_verify_signature(&device_keys.public_key, firmware_hash, 32, &sig)) {
        firmware_signed = 1;
    }
}

void process_rsa_signed_command(uint8_t* cmd, uint16_t len, rsa_signature_t* sig) {
    if (!firmware_signed) return;
    
    uint8_t hash[32];
    sha256(cmd, len, hash);
    
    if (!rsa_verify_signature(&device_keys.public_key, hash, 32, sig)) {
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
    
    if (!firmware_signed) {
        return 1;
    }
    
    while(1) {
        uint8_t buffer[256];
        uint16_t received = receive_data(buffer, 256);
        
        if (received > 256) {
            rsa_signature_t sig;
            memcpy(&sig, buffer + received - 256, 256);
            process_rsa_signed_command(buffer, received - 256, &sig);
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
