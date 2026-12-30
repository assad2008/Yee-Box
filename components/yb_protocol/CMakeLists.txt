idf_component_register(
    SRCS
        "yb_protocol.c"
        "yb_strict_json.c"
        "yb_messages.c"
    INCLUDE_DIRS "include"
    REQUIRES json esp_common
)
