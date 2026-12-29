#pragma once

#include <stdbool.h>
#include "cJSON.h"

/**
 * @brief Print the board information banner (chip, flash, PSRAM, heap, reset reason) to the log.
 */
void board_info_log_banner(void);

/**
 * @brief Build a JSON object with chip / memory / runtime information.
 *        Caller owns the returned object (cJSON_Delete).
 */
cJSON *board_info_to_json(void);

/**
 * @brief Read the internal temperature sensor. Returns false if unavailable.
 */
bool board_read_temp(float *out_celsius);

/**
 * @brief Run a quick memory self-test (PSRAM and internal RAM bandwidth + checksum).
 *        Caller owns the returned object (cJSON_Delete).
 */
cJSON *board_selftest_to_json(void);
