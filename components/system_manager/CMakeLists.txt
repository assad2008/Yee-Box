idf_component_register(
    SRCS
        "system_manager.c"
        "syslog.c"
        "sys_time.c"
    INCLUDE_DIRS "include"
    REQUIRES config_store auth jobs json esp_timer esp_event esp_system esp_hw_support esp_partition app_update esp_app_format esp_psram esp_netif lwip mbedtls spi_flash
)
