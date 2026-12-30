idf_component_register(
    SRCS "net_tools.c"
    INCLUDE_DIRS "include"
    REQUIRES jobs config_store system_manager tunnel_client yb_protocol lwip mbedtls esp-tls esp_timer esp_netif
)
