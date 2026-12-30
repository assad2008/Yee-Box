idf_component_register(
    SRCS
        "config_store.c"
        "config_validate.c"
    INCLUDE_DIRS "include"
    REQUIRES nvs_flash esp_event json yb_protocol esp_timer
)
