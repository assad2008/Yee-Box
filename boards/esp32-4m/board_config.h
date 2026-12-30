#pragma once

/* -------------------------------------------------------------------------
 * YeeBox board profile: esp32-4m
 * Classic ESP32-WROOM-32 class, 4 MiB Flash, no PSRAM.
 * ------------------------------------------------------------------------- */

#define YB_BOARD_ID                     "esp32-4m"
#define YB_BOARD_TARGET                 "esp32"
#define YB_BOARD_PROJECT_NAME           "yb-esp32-4m-p1"
#define YB_BOARD_LAYOUT_ID              "esp32-4m-p1"

#define YB_BOARD_EXPECTED_FLASH_BYTES   (4u * 1024u * 1024u)
#define YB_BOARD_EXPECTED_PSRAM_BYTES   0u
#define YB_BOARD_HAS_PSRAM              0

#define YB_BOARD_HAS_RGB                0
#define YB_BOARD_RGB_GPIO               (-1)

#define YB_BOARD_HAS_TEMP_SENSOR        0
#define YB_BOARD_HAS_BOOT_BUTTON        1
#define YB_BOARD_BOOT_GPIO              0

#define YB_BOARD_MAX_SESSIONS           1
#define YB_BOARD_MAX_RULES              8
#define YB_BOARD_MAX_ENABLED_RULES      4
#define YB_BOARD_MAX_SOURCES            8
#define YB_BOARD_MAX_TASKS              4
#define YB_BOARD_RUN_HISTORY            16
#define YB_BOARD_MAX_CONFIRMS           4
#define YB_BOARD_JOB_TERMINAL_KEEP      6
#define YB_BOARD_SCAN_MAX_KEEP          20
#define YB_BOARD_MAX_LOGS               64
#define YB_BOARD_LOG_MAX_BYTES          256
#define YB_BOARD_RELAY_BUF_BYTES        4096
#define YB_BOARD_MAX_DATA_HANDSHAKES    1
#define YB_BOARD_MAX_HTTP_SOCKETS       1

#define YB_BOARD_OTA_SLOT_BYTES         (0x1b0000u)
#define YB_BOARD_MAX_PBKDF2_ITER        600000
