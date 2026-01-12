#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "10.0.0-Mixed"

static mixed_crypto_state_t crypto_state;

void init_device(void) {
    mixed_crypto_init(&crypto_state);
    kettle_init();
}

int process_mixed_command(uint8_t* data, uint16_t len) {
    if (len < 64) return 0;
    
    uint8_t decrypted[256];
    uint8_t verified = 0;
    
    uint8_t* encrypted_cmd = data;
    uint16_t encrypted_len = len - 64;
    ed25519_signature_t* sig = (ed25519_signature_t*)(data + encrypted_len);
    
    if (ed25519_verify(&crypto_state.ed25519_public, encrypted_cmd, encrypted_len, sig)) {
        aes256_decrypt(crypto_state.aes_key, crypto_state.aes_iv, encrypted_cmd, encrypted_len, decrypted);
        verified = 1;
    }
    
    if (!verified) return 0;
    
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
    
    return 1;
}

int main(void) {
    init_device();
    
    while(1) {
        uint8_t buffer[256];
        uint16_t received = receive_data(buffer, 256);
        
        if (received >= 64) {
            process_mixed_command(buffer, received);
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
