#include "kettle_control.h"
#include <stdint.h>

static uint16_t target_temp = 0;
static uint8_t is_running = 0;
static uint16_t current_temp = 20;

void kettle_init(void) {
    target_temp = 0;
    is_running = 0;
    current_temp = 20;
}

void kettle_set_temperature(uint16_t temp) {
    target_temp = temp;
}

void kettle_start(void) {
    if (target_temp > 0) {
        is_running = 1;
    }
}

void kettle_stop(void) {
    is_running = 0;
}

void kettle_get_status(void) {
}

void kettle_update(void) {
    if (is_running && current_temp < target_temp) {
        current_temp++;
    } else if (!is_running && current_temp > 20) {
        current_temp--;
    }
}

void delay_ms(uint16_t ms) {
    volatile uint16_t i;
    for (i = 0; i < ms * 1000; i++);
}

uint16_t receive_data(uint8_t* buffer, uint16_t max_len) {
    return 0;
}
