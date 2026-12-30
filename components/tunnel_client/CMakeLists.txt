idf_component_register(
    SRCS "tunnel_client.c"
    INCLUDE_DIRS "include"
    REQUIRES yb_protocol tcp_relay config_store system_manager mbedtls esp-tls esp_wifi lwip esp_timer esp_app_format esp_event
)
