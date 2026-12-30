#pragma once

/* -------------------------------------------------------------------------
 * YeeBox board profile: s3-n16r8
 * ESP32-S3, 16 MiB Flash, 8 MiB octal PSRAM.
 * ------------------------------------------------------------------------- */

#define YB_BOARD_ID                     "s3-n16r8"
#define YB_BOARD_TARGET                 "esp32s3"
#define YB_BOARD_PROJECT_NAME           "yb-s3-n16r8-p1"
#define YB_BOARD_LAYOUT_ID              "s3-n16r8-p1"

#define YB_BOARD_EXPECTED_FLASH_BYTES   (16u * 1024u * 1024u)
#define YB_BOARD_EXPECTED_PSRAM_BYTES   (8u * 1024u * 1024u)
#define YB_BOARD_HAS_PSRAM              1

#define YB_BOARD_HAS_RGB                1
#define YB_BOARD_RGB_GPIO               48

#define YB_BOARD_HAS_TEMP_SENSOR        1
#define YB_BOARD_HAS_BOOT_BUTTON        1
#define YB_BOARD_BOOT_GPIO              0

#define YB_BOARD_MAX_SESSIONS           4
#define YB_BOARD_MAX_RULES              32
#define YB_BOARD_MAX_ENABLED_RULES      16
#define YB_BOARD_MAX_SOURCES            8
#define YB_BOARD_MAX_TASKS              16
#define YB_BOARD_RUN_HISTORY            64
#define YB_BOARD_MAX_CONFIRMS           8
#define YB_BOARD_JOB_TERMINAL_KEEP      16
#define YB_BOARD_SCAN_MAX_KEEP          40
#define YB_BOARD_MAX_LOGS               256
#define YB_BOARD_LOG_MAX_BYTES          256
#define YB_BOARD_RELAY_BUF_BYTES        8192
#define YB_BOARD_MAX_DATA_HANDSHAKES    2
#define YB_BOARD_MAX_HTTP_SOCKETS       4

#define YB_BOARD_OTA_SLOT_BYTES         (0x400000u)
#define YB_BOARD_MAX_PBKDF2_ITER        600000
