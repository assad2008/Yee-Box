idf_component_register(
    SRCS "scheduler.c"
    INCLUDE_DIRS "include"
    REQUIRES jobs config_store system_manager net_tools yb_protocol json esp_timer esp_event
)
