#include <stdio.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_system.h"
#include "nvs_flash.h"

#include "board_info.h"
#include "led_rgb.h"
#include "wifi_mgr.h"
#include "web_server.h"

static const char *TAG = "app";

#define APP_VERSION "1.0.0"

static void nvs_init(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "NVS needs erase, reformatting...");
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

void app_main(void)
{
    ESP_LOGI(TAG, "==================================================");
    ESP_LOGI(TAG, " ESP32-S3-N16R8 Board Panel v%s", APP_VERSION);
    ESP_LOGI(TAG, "==================================================");

    nvs_init();

    board_info_log_banner();

    ESP_ERROR_CHECK(led_rgb_init(LED_RGB_DEFAULT_GPIO));
    ESP_ERROR_CHECK(wifi_mgr_init());
    ESP_ERROR_CHECK(web_server_start());

    ESP_LOGI(TAG, "Ready.");
    ESP_LOGI(TAG, "  Dashboard (SoftAP): http://192.168.4.1  (SSID ESP32S3-Panel / pass esp32s3ap)");
    ESP_LOGI(TAG, "  Dashboard (STA)   : http://<station-ip>  (see log above)");
    ESP_LOGI(TAG, "  BOOT button toggles the RGB LED on/off");
}
