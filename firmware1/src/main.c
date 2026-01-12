#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto_module.h"
#include "kettle_control.h"

#define FIRMWARE_VERSION "1.0.0-AES256"
#define MAX_TEMP 100
#define MIN_TEMP 40

static uint8_t device_key[32];
static uint8_t session_key[32];
static int authenticated = 0;

void init_device(void) {
    generate_device_key(device_key);
    kettle_init();
}

int authenticate_command(uint8_t* cmd, uint16_t cmd_len, uint8_t* signature) {
    uint8_t hmac[32];
    hmac_sha256(device_key, 32, cmd, cmd_len, hmac);
    return memcmp(hmac, signature, 32) == 0;
}

void process_command(uint8_t* encrypted_cmd, uint16_t len) {
    uint8_t decrypted[256];
    uint8_t iv[16];
    
    memcpy(iv, encrypted_cmd, 16);
    aes256_decrypt(session_key, iv, encrypted_cmd + 16, len - 16, decrypted);
    
    uint8_t cmd_type = decrypted[0];
    uint16_t temp = (decrypted[1] << 8) | decrypted[2];
    
    if (temp < MIN_TEMP || temp > MAX_TEMP) return;
    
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
        case 0x04:
            kettle_get_status();
            break;
    }
}

int main(void) {
    init_device();
    
    while(1) {
        uint8_t buffer[256];
        uint16_t received = receive_data(buffer, 256);
        
        if (received > 0) {
            if (authenticated) {
                process_command(buffer, received);
            } else {
                if (establish_session(buffer, received, session_key)) {
                    authenticated = 1;
                }
            }
        }
        
        kettle_update();
        delay_ms(100);
    }
    
    return 0;
}
