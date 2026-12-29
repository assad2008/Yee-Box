idf_component_register(
    SRCS "main.c"
         "board_info.c"
         "led_rgb.c"
         "wifi_mgr.c"
         "web_server.c"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "www/index.html"
    REQUIRES
        esp_wifi
        esp_event
        esp_netif
        nvs_flash
        esp_http_server
        json
        esp_driver_rmt
        esp_driver_tsens
        esp_driver_gpio
        esp_psram
        esp_app_format
        esp_timer
        esp_hw_support
        esp_common
        spi_flash
        heap
        esp_system
        lwip
)
