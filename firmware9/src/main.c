#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "9.0.0-Blowfish"

static blowfish_key_t bf_key;

void init_device(void) {
    uint8_t key_data[32];
    generate_key(key_data);
    blowfish_init(&bf_key, key_data, 32);
    kettle_init();
}

void process_encrypted_command(uint8_t* encrypted, uint16_t len) {
    if (len % 8 != 0) return;
    
    uint8_t decrypted[256];
    blowfish_decrypt(&bf_key, encrypted, len, decrypted);
    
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
    
    while(1) {
        uint8_t buffer[256];
        uint16_t received = receive_data(buffer, 256);
        
        if (received > 0 && received % 8 == 0) {
            process_encrypted_command(buffer, received);
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
