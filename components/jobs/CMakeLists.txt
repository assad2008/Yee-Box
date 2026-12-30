idf_component_register(
    SRCS "jobs.c"
    INCLUDE_DIRS "include"
    REQUIRES json esp_timer freertos
)
