#include "led_rgb.h"

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/rmt_tx.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs.h"

static const char *TAG = "led_rgb";

#define LED_NVS_NS       "panel"
#define LED_NVS_KEY_PIN  "led_pin"
#define LED_RMT_RES_HZ   (10 * 1000 * 1000)   /* 10 MHz, 1 tick = 0.1 us */

#define BOOT_BTN_GPIO    0
#define LED_TASK_PERIOD_MS 20

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static led_state_t s_state = {
    .mode = LED_MODE_RAINBOW,
    .r = 0, .g = 150, .b = 255,
    .brightness = 50,
    .pin = LED_RGB_DEFAULT_GPIO,
};
static led_mode_t s_prev_mode = LED_MODE_SOLID;

/* Owned by the LED task (except s_req_pin which is written by request_pin) */
static rmt_channel_handle_t s_chan;
static rmt_encoder_handle_t s_enc;
static int s_active_pin = -1;
static volatile int s_req_pin = -1;
static bool s_force_refresh;

/* ---------------- helpers ---------------- */

bool led_rgb_valid_pin(int gpio)
{
    if (gpio < 0 || gpio > 48) {
        return false;
    }
    switch (gpio) {
    /* strapping / boot */
    case 0: case 3: case 45: case 46:
    /* native USB D-/D+ */
    case 19: case 20:
    /* UART0 (CH340 console) */
    case 43: case 44:
    /* not present on ESP32-S3 */
    case 22: case 23: case 24: case 25:
    /* SPI flash / octal PSRAM (GPIO26-32 flash, GPIO33-37 PSRAM) */
    case 26: case 27: case 28: case 29: case 30: case 31: case 32:
    case 33: case 34: case 35: case 36: case 37:
        return false;
    default:
        return true;
    }
}

static void hsv2rgb(uint16_t h, uint8_t s, uint8_t v, uint8_t *r, uint8_t *g, uint8_t *b)
{
    h = h % 360;
    uint8_t region = (uint8_t)(h / 60);
    uint16_t rem = (uint16_t)((h - region * 60) * 255 / 60);
    uint8_t p = (uint8_t)((uint16_t)v * (255 - s) / 255);
    uint8_t q = (uint8_t)((uint16_t)v * (255 - ((uint16_t)s * rem) / 255) / 255);
    uint8_t t = (uint8_t)((uint16_t)v * (255 - ((uint16_t)s * (255 - rem)) / 255) / 255);
    switch (region) {
    case 0:  *r = v; *g = t; *b = p; break;
    case 1:  *r = q; *g = v; *b = p; break;
    case 2:  *r = p; *g = v; *b = t; break;
    case 3:  *r = p; *g = q; *b = v; break;
    case 4:  *r = t; *g = p; *b = v; break;
    default: *r = v; *g = p; *b = q; break;
    }
}

static inline uint8_t scale8(uint8_t c, uint32_t pct)
{
    return (uint8_t)((uint32_t)c * pct / 100);
}

/* ---------------- RMT / WS2812 ---------------- */

static void rmt_release(void)
{
    if (s_chan) {
        rmt_disable(s_chan);
        rmt_del_channel(s_chan);
        s_chan = NULL;
    }
    if (s_enc) {
        rmt_del_encoder(s_enc);
        s_enc = NULL;
    }
}

static esp_err_t rmt_setup(int gpio)
{
    rmt_release();

    rmt_tx_channel_config_t ch_cfg = {
        .gpio_num = gpio,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = LED_RMT_RES_HZ,
        .mem_block_symbols = 48,
        .trans_queue_depth = 4,
    };
    esp_err_t err = rmt_new_tx_channel(&ch_cfg, &s_chan);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "rmt_new_tx_channel(gpio %d) failed: %s", gpio, esp_err_to_name(err));
        return err;
    }

    /* WS2812B: T0H=0.3us T0L=0.9us, T1H=0.9us T1L=0.3us (1 tick = 0.1us) */
    rmt_bytes_encoder_config_t enc_cfg = {
        .bit0 = { .level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9 },
        .bit1 = { .level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3 },
        .flags.msb_first = 1,
    };
    err = rmt_new_bytes_encoder(&enc_cfg, &s_enc);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "rmt_new_bytes_encoder failed: %s", esp_err_to_name(err));
        rmt_release();
        return err;
    }

    err = rmt_enable(s_chan);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "rmt_enable failed: %s", esp_err_to_name(err));
        rmt_release();
        return err;
    }
    s_active_pin = gpio;
    ESP_LOGI(TAG, "WS2812 output on GPIO%d", gpio);
    return ESP_OK;
}

static void ws2812_write(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_chan || !s_enc) {
        return;
    }
    uint8_t grb[3] = { g, r, b };
    rmt_transmit_config_t tx_cfg = {
        .loop_count = 0,
        .flags.eot_level = 0,
    };
    if (rmt_transmit(s_chan, s_enc, grb, sizeof(grb), &tx_cfg) == ESP_OK) {
        rmt_tx_wait_all_done(s_chan, 50);
    }
    /* keep data line low > 50us to latch */
    vTaskDelay(pdMS_TO_TICKS(1));
}

static void save_pin_to_nvs(int gpio)
{
    nvs_handle_t h;
    if (nvs_open(LED_NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    int32_t v = gpio;
    if (nvs_set_i32(h, LED_NVS_KEY_PIN, v) == ESP_OK) {
        nvs_commit(h);
    }
    nvs_close(h);
}

static int load_pin_from_nvs(void)
{
    nvs_handle_t h;
    int32_t v = -1;
    if (nvs_open(LED_NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_i32(h, LED_NVS_KEY_PIN, &v) != ESP_OK) {
            v = -1;
        }
        nvs_close(h);
    }
    return (int)v;
}

/* ---------------- public setters ---------------- */

void led_rgb_set_mode(led_mode_t mode)
{
    if (mode < LED_MODE_OFF || mode > LED_MODE_RAINBOW) {
        return;
    }
    taskENTER_CRITICAL(&s_mux);
    if (mode != LED_MODE_OFF && s_state.mode != LED_MODE_OFF) {
        s_prev_mode = mode;
    }
    s_state.mode = mode;
    taskEXIT_CRITICAL(&s_mux);
}

void led_rgb_set_color(uint8_t r, uint8_t g, uint8_t b)
{
    taskENTER_CRITICAL(&s_mux);
    s_state.r = r;
    s_state.g = g;
    s_state.b = b;
    taskEXIT_CRITICAL(&s_mux);
}

void led_rgb_set_brightness(uint8_t pct)
{
    if (pct > 100) {
        pct = 100;
    }
    taskENTER_CRITICAL(&s_mux);
    s_state.brightness = pct;
    taskEXIT_CRITICAL(&s_mux);
}

esp_err_t led_rgb_request_pin(int gpio)
{
    if (!led_rgb_valid_pin(gpio)) {
        return ESP_ERR_INVALID_ARG;
    }
    taskENTER_CRITICAL(&s_mux);
    s_state.pin = gpio;      /* immediate feedback for status/API; LED task applies RMT setup */
    taskEXIT_CRITICAL(&s_mux);
    s_req_pin = gpio;
    return ESP_OK;
}

void led_rgb_get_state(led_state_t *out)
{
    if (!out) {
        return;
    }
    taskENTER_CRITICAL(&s_mux);
    *out = s_state;
    taskEXIT_CRITICAL(&s_mux);
}

cJSON *led_rgb_state_json(void)
{
    led_state_t st;
    led_rgb_get_state(&st);

    const char *mode = "off";
    switch (st.mode) {
    case LED_MODE_SOLID:   mode = "solid";   break;
    case LED_MODE_BREATH:  mode = "breath";  break;
    case LED_MODE_RAINBOW: mode = "rainbow"; break;
    default:               mode = "off";     break;
    }

    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return NULL;
    }
    cJSON_AddStringToObject(o, "mode", mode);
    cJSON_AddNumberToObject(o, "r", st.r);
    cJSON_AddNumberToObject(o, "g", st.g);
    cJSON_AddNumberToObject(o, "b", st.b);
    cJSON_AddNumberToObject(o, "brightness", st.brightness);
    cJSON_AddNumberToObject(o, "pin", st.pin);
    return o;
}

/* ---------------- task ---------------- */

static void led_task(void *arg)
{
    uint8_t last_r = 255, last_g = 255, last_b = 255;

    /* BOOT button debounce state */
    int btn_prev = gpio_get_level(BOOT_BTN_GPIO);
    int btn_cnt = 0;

    for (;;) {
        /* 1. handle pin change request */
        int req = s_req_pin;
        if (req >= 0) {
            s_req_pin = -1;
            if (rmt_setup(req) == ESP_OK) {
                taskENTER_CRITICAL(&s_mux);
                s_state.pin = req;
                taskEXIT_CRITICAL(&s_mux);
                save_pin_to_nvs(req);
                s_force_refresh = true;
            }
        }

        /* 2. BOOT button toggles LED off / restore previous mode */
        int cur = gpio_get_level(BOOT_BTN_GPIO);
        if (cur != btn_prev) {
            if (++btn_cnt >= 3) {          /* stable for ~60ms */
                btn_prev = cur;
                btn_cnt = 0;
                if (cur == 0) {
                    led_mode_t now;
                    taskENTER_CRITICAL(&s_mux);
                    now = s_state.mode;
                    if (now == LED_MODE_OFF) {
                        s_state.mode = s_prev_mode;
                    } else {
                        s_prev_mode = now;
                        s_state.mode = LED_MODE_OFF;
                    }
                    taskEXIT_CRITICAL(&s_mux);
                    ESP_LOGI(TAG, "BOOT pressed -> LED %s",
                             (now == LED_MODE_OFF) ? "on" : "off");
                }
            }
        } else {
            btn_cnt = 0;
        }

        /* 3. compute output for this frame */
        led_state_t st;
        led_rgb_get_state(&st);

        static const char *mode_names[] = { "off", "solid", "breath", "rainbow" };
        ESP_LOGD(TAG, "%s", mode_names[st.mode]);

        uint64_t now_ms = (uint64_t)(esp_timer_get_time() / 1000);
        uint8_t r = 0, g = 0, b = 0;

        if (st.mode == LED_MODE_SOLID) {
            r = scale8(st.r, st.brightness);
            g = scale8(st.g, st.brightness);
            b = scale8(st.b, st.brightness);
        } else if (st.mode == LED_MODE_BREATH) {
            const uint32_t period = 2400;       /* ms */
            uint32_t ph = (uint32_t)(now_ms % period);
            uint32_t half = period / 2;
            uint32_t tri = (ph < half) ? (ph * 100 / half) : ((period - ph) * 100 / half); /* 0..100 */
            uint32_t eff = (uint32_t)st.brightness * (15 + tri * 85 / 100) / 100;          /* 0..brightness */
            r = scale8(st.r, eff);
            g = scale8(st.g, eff);
            b = scale8(st.b, eff);
        } else if (st.mode == LED_MODE_RAINBOW) {
            uint16_t hue = (uint16_t)((now_ms % 4000) * 360 / 4000);
            hsv2rgb(hue, 255, 255, &r, &g, &b);
            r = scale8(r, st.brightness);
            g = scale8(g, st.brightness);
            b = scale8(b, st.brightness);
        }
        /* LED_MODE_OFF -> stays 0,0,0 */

        if (s_force_refresh || r != last_r || g != last_g || b != last_b) {
            ws2812_write(r, g, b);
            last_r = r; last_g = g; last_b = b;
            s_force_refresh = false;
        }

        vTaskDelay(pdMS_TO_TICKS(LED_TASK_PERIOD_MS));
    }
}

esp_err_t led_rgb_init(int default_pin)
{
    /* BOOT button as input with pull-up */
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << BOOT_BTN_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&io);

    int pin = load_pin_from_nvs();
    if (!led_rgb_valid_pin(pin)) {
        pin = led_rgb_valid_pin(default_pin) ? default_pin : LED_RGB_DEFAULT_GPIO;
    }

    taskENTER_CRITICAL(&s_mux);
    s_state.pin = pin;
    taskEXIT_CRITICAL(&s_mux);
    s_req_pin = pin;    /* LED task performs the initial RMT setup on this pin */

    BaseType_t ok = xTaskCreate(led_task, "led_rgb", 4096, NULL, 4, NULL);
    if (ok != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "LED task started (saved/default pin GPIO%d)", pin);
    return ESP_OK;
}
