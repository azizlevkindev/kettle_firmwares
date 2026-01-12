#ifndef KETTLE_CONTROL_H
#define KETTLE_CONTROL_H

void kettle_init(void);
void kettle_set_temperature(uint16_t temp);
void kettle_start(void);
void kettle_stop(void);
void kettle_get_status(void);
void kettle_update(void);
void delay_ms(uint16_t ms);
uint16_t receive_data(uint8_t* buffer, uint16_t max_len);

#endif
