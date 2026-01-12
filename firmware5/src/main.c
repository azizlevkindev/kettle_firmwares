#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "5.0.0-HMAC256"

static uint8_t secret_key[32];

void init_device(void) {
    generate_secret_key(secret_key);
    kettle_init();
}

int verify_hmac(uint8_t* data, uint16_t data_len, uint8_t* received_hmac) {
    uint8_t computed_hmac[32];
    hmac_sha256_compute(secret_key, 32, data, data_len, computed_hmac);
    return memcmp(computed_hmac, received_hmac, 32) == 0;
}

void process_authenticated_command(uint8_t* cmd, uint16_t len) {
    if (len < 32) return;
    
    uint8_t received_hmac[32];
    memcpy(received_hmac, cmd + len - 32, 32);
    
    if (!verify_hmac(cmd, len - 32, received_hmac)) {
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
        
        if (received >= 32) {
            process_authenticated_command(buffer, received);
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
