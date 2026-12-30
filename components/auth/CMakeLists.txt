idf_component_register(
    SRCS "auth.c"
    INCLUDE_DIRS "include"
    REQUIRES config_store nvs_flash mbedtls esp_timer esp_hw_support
)
