#pragma once

#include "esp_err.h"

/**
 * @brief Start the HTTP server on port 80 serving the dashboard and JSON API.
 */
esp_err_t web_server_start(void);
