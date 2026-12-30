idf_component_register(
    SRCS "tcp_relay.c"
    INCLUDE_DIRS "include"
    REQUIRES yb_protocol esp-tls lwip esp_timer esp_hw_support esp_common
)
