#pragma once

#include <stdbool.h>
#include "esp_err.h"
#include "cJSON.h"

/**
 * @brief Initialize NVS-backed Wi-Fi manager in AP+STA mode.
 *        SoftAP is always on; STA connects using saved credentials (if any).
 */
esp_err_t wifi_mgr_init(void);

/** @brief STA / AP status as JSON. Caller owns the object. */
cJSON *wifi_mgr_status_json(void);

/** @brief Start an asynchronous Wi-Fi scan. Returns ESP_ERR_INVALID_STATE if already scanning. */
esp_err_t wifi_mgr_scan_start(void);

/** @brief Small JSON: {scanning, done, error, has_results}. */
cJSON *wifi_mgr_scan_meta_json(void);

/** @brief JSON: {scanning, done, error, results:[{ssid,rssi,channel,auth,bssid}]}. */
cJSON *wifi_mgr_scan_results_json(void);

/**
 * @brief Save credentials to NVS and (re)connect the station.
 *        If password is NULL, the saved password is reused when ssid equals the
 *        saved SSID; otherwise the network is treated as open (empty password).
 */
esp_err_t wifi_mgr_connect(const char *ssid, const char *password);

/** @brief Forget saved credentials and disconnect the station. */
void wifi_mgr_forget(void);
