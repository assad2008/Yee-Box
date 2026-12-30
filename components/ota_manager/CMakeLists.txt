idf_component_register(
    SRCS "ota_manager.c"
    INCLUDE_DIRS "include"
    REQUIRES config_store system_manager jobs app_update esp_partition esp_app_format bootloader_support esp_timer esp_system json
)
