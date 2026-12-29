#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "cJSON.h"

#define LED_RGB_DEFAULT_GPIO 48

typedef enum {
    LED_MODE_OFF = 0,
    LED_MODE_SOLID,
    LED_MODE_BREATH,
    LED_MODE_RAINBOW,
} led_mode_t;

typedef struct {
    led_mode_t mode;
    uint8_t r, g, b;
    uint8_t brightness;   /* 0..100 */
    int pin;
} led_state_t;

/**
 * @brief Initialize the on-board WS2812 RGB LED and start the animation task.
 *        If a valid pin was saved in NVS it is used, otherwise default_pin.
 */
esp_err_t led_rgb_init(int default_pin);

/** @brief Returns true if the GPIO can safely be used for the RGB LED. */
bool led_rgb_valid_pin(int gpio);

/** @brief Request switching the LED data pin at runtime (takes effect in LED task). */
esp_err_t led_rgb_request_pin(int gpio);

void led_rgb_set_mode(led_mode_t mode);
void led_rgb_set_color(uint8_t r, uint8_t g, uint8_t b);
void led_rgb_set_brightness(uint8_t pct);

void led_rgb_get_state(led_state_t *out);

/** @brief Build JSON: {mode, r, g, b, brightness, pin}. Caller owns the object. */
cJSON *led_rgb_state_json(void);
