#include "system_manager.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_partition.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "esp_idf_version.h"
#if CONFIG_SPIRAM
#include "esp_psram.h"
#endif

#include "board_config.h"
#include "config_store.h"
#include "auth.h"
#include "yb_protocol.h"

static const char *TAG = "sys_mgr";

#define MAX_PROVIDERS 4
#define MAX_HW_ISSUES 8

typedef struct {
    system_status_provider_t fn;
    void *arg;
} status_provider_t;

bool system_apply_settings_from_snapshot(void);

static SemaphoreHandle_t s_state_lock;
static TaskHandle_t s_protect_task;
static void (*s_retry_cb)(void);
static status_provider_t s_status_providers[MAX_PROVIDERS];
static system_int_provider_t s_socket_provider;
static void *s_socket_arg;
static system_int_provider_t s_session_provider;
static void *s_session_arg;

static bool s_hw_ok;
static char s_hw_issues[MAX_HW_ISSUES][96] EXT_RAM_BSS_ATTR;
static int s_hw_issue_count;

static volatile bool s_protect_active;
static char s_protect_reason[96];
static volatile bool s_maintenance_lock;

/* Stack and byte-buffer allocations cannot use 32-bit-only IRAM. */
#define INTERNAL_HEAP_CAPS (MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)

/* S3 and classic thresholds (section 11.2) */
#if YB_BOARD_HAS_PSRAM
#define TOOL_MIN_FREE       (64u * 1024u)
#define TOOL_MIN_LARGEST    (24u * 1024u)
#define TOOL_MAX_SOCK_FREE  4
#define SESSION_MIN_FREE    (40u * 1024u)
#define SESSION_MIN_LARGEST (16u * 1024u)
#define SESSION_MAX_SOCK_FREE 2
#define EXIT_MIN_FREE       (80u * 1024u)
#define EXIT_MIN_LARGEST    (32u * 1024u)
#define EXIT_MIN_SOCK_FREE  6
#else
#define TOOL_MIN_FREE       (32u * 1024u)
#define TOOL_MIN_LARGEST    (12u * 1024u)
#define TOOL_MAX_SOCK_FREE  2
#define SESSION_MIN_FREE    (20u * 1024u)
#define SESSION_MIN_LARGEST (8u * 1024u)
#define SESSION_MAX_SOCK_FREE 1
#define EXIT_MIN_FREE       (44u * 1024u)
#define EXIT_MIN_LARGEST    (18u * 1024u)
#define EXIT_MIN_SOCK_FREE  3
#endif

/* ------------------------------------------------------------------------- */
/* Hardware check                                                            */
/* ------------------------------------------------------------------------- */

static void add_issue(const char *code, const char *detail)
{
    if (s_hw_issue_count >= MAX_HW_ISSUES) return;
    snprintf(s_hw_issues[s_hw_issue_count], sizeof(s_hw_issues[0]), "%s: %s", code, detail);
    s_hw_issue_count++;
}

bool system_check_hardware(void)
{
    s_hw_ok = true;
    s_hw_issue_count = 0;

    esp_chip_info_t ci;
    esp_chip_info(&ci);
#if CONFIG_IDF_TARGET_ESP32S3
    if (ci.model != CHIP_ESP32S3) add_issue("CHIP_MISMATCH", "expected ESP32-S3");
#elif CONFIG_IDF_TARGET_ESP32
    if (ci.model != CHIP_ESP32) add_issue("CHIP_MISMATCH", "expected ESP32");
#else
    add_issue("CHIP_UNSUPPORTED", YB_BOARD_TARGET);
#endif
#if CONFIG_IDF_TARGET_ESP32
    if (ci.revision < 300) {
        /* Classic ESP32 software signature scheme requires rev3+ */
        add_issue("CHIP_REV_UNSUPPORTED", "ESP32 rev3.0 or newer required");
    }
#endif

    uint32_t flash = 0;
    if (esp_flash_get_size(NULL, &flash) != ESP_OK || flash != YB_BOARD_EXPECTED_FLASH_BYTES) {
        char buf[64];
        snprintf(buf, sizeof(buf), "found %lu bytes expected %lu", (unsigned long)flash,
                 (unsigned long)YB_BOARD_EXPECTED_FLASH_BYTES);
        add_issue("FLASH_MISMATCH", buf);
    }
#if YB_BOARD_HAS_PSRAM
    size_t psram = esp_psram_is_initialized() ? esp_psram_get_size() : 0;
    if (psram != YB_BOARD_EXPECTED_PSRAM_BYTES) {
        char buf[64];
        snprintf(buf, sizeof(buf), "found %lu bytes expected %lu", (unsigned long)psram,
                 (unsigned long)YB_BOARD_EXPECTED_PSRAM_BYTES);
        add_issue("PSRAM_MISMATCH", buf);
    }
#endif

    const uint32_t slot = YB_BOARD_OTA_SLOT_BYTES;
    const esp_partition_t *ota0 = esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_APP_OTA_0, NULL);
    const esp_partition_t *ota1 = esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_APP_OTA_1, NULL);
    const esp_partition_t *otadata = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_OTA, NULL);
    const esp_partition_t *cfg = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, "yb_cfg");
    if (!ota0 || ota0->address != 0x10000 || ota0->size != slot ||
        !ota1 || ota1->address != 0x10000 + slot || ota1->size != slot ||
        !otadata || otadata->address != 0x10000 + 2 * slot || otadata->size != 0x2000 ||
        !cfg || cfg->address != 0x10000 + 2 * slot + 0x2000 || cfg->size != 0x80000) {
        add_issue("LAYOUT_MISMATCH", "partition layout does not match board profile");
    }

    const esp_app_desc_t *desc = esp_app_get_description();
    if (!desc || strcmp(desc->project_name, YB_BOARD_PROJECT_NAME) != 0) {
        char buf[96];
        snprintf(buf, sizeof(buf), "project '%s' expected '%s'",
                 desc ? desc->project_name : "?", YB_BOARD_PROJECT_NAME);
        add_issue("PROJECT_MISMATCH", buf);
    }

    if (s_hw_issue_count > 0) {
        s_hw_ok = false;
        for (int i = 0; i < s_hw_issue_count; i++) {
            ESP_LOGE(TAG, "hardware check: %s", s_hw_issues[i]);
        }
    } else {
        ESP_LOGI(TAG, "hardware check OK: board=%s layout=%s project=%s",
                 YB_BOARD_ID, YB_BOARD_LAYOUT_ID, YB_BOARD_PROJECT_NAME);
    }
    return s_hw_ok;
}

bool system_hardware_ok(void)
{
    return s_hw_ok;
}

/* ------------------------------------------------------------------------- */
/* Init                                                                      */
/* ------------------------------------------------------------------------- */

static void protection_task(void *arg);

esp_err_t system_manager_init(void)
{
    if (s_state_lock && s_protect_task && system_time_is_ready()) return ESP_OK;
    if (!s_state_lock) s_state_lock = xSemaphoreCreateMutex();
    if (!s_state_lock) return ESP_ERR_NO_MEM;
    s_protect_active = false;
    s_maintenance_lock = false;
    s_protect_reason[0] = '\0';
    esp_err_t time_err = system_time_init_internal();
    if (time_err != ESP_OK) {
        vSemaphoreDelete(s_state_lock);
        s_state_lock = NULL;
        ESP_LOGE(TAG, "system time init failed: %s", esp_err_to_name(time_err));
        return time_err;
    }
    system_check_hardware();
    (void)system_apply_settings_from_snapshot();
    if (!s_protect_task) {
        if (xTaskCreate(protection_task, "sys_protect", 4096, NULL, 2, &s_protect_task) != pdPASS) {
            s_protect_task = NULL;
            vSemaphoreDelete(s_state_lock);
            s_state_lock = NULL;
            return ESP_ERR_NO_MEM;
        }
    }
    return ESP_OK;
}

bool system_manager_ready(void)
{
    return s_state_lock != NULL && s_protect_task != NULL && system_time_is_ready();
}

void system_manager_set_retry_cb(void (*fn)(void))
{
    s_retry_cb = fn;
}

void system_manager_register_status_provider(system_status_provider_t fn, void *arg)
{
    if (!fn) return;
    for (int i = 0; i < MAX_PROVIDERS; i++) {
        if (!s_status_providers[i].fn) {
            s_status_providers[i].fn = fn;
            s_status_providers[i].arg = arg;
            return;
        }
    }
}

void system_manager_register_socket_provider(system_int_provider_t fn, void *arg)
{
    s_socket_provider = fn;
    s_socket_arg = arg;
}

void system_manager_register_session_provider(system_int_provider_t fn, void *arg)
{
    s_session_provider = fn;
    s_session_arg = arg;
}

/* ------------------------------------------------------------------------- */
/* Settings / menu wrappers                                                  */
/* ------------------------------------------------------------------------- */

bool system_validate_settings(const cJSON *settings, char *field, size_t field_sz,
                              char *msg, size_t msg_sz)
{
    return config_validate_settings(settings, field, field_sz, msg, msg_sz);
}

void system_apply_settings(const cJSON *settings)
{
    if (!settings) return;
    const char *lvl = NULL;
    const cJSON *jl = cJSON_GetObjectItemCaseSensitive(settings, "logLevel");
    if (jl && cJSON_IsString(jl)) lvl = jl->valuestring;
    if (!lvl) lvl = "info";
    esp_log_level_t level = ESP_LOG_INFO;
    syslog_level_from_name(lvl, &level);
    esp_log_level_set("*", level);
    system_time_on_settings_changed();
}

bool system_apply_settings_from_snapshot(void)
{
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return false;
    cJSON *settings = cJSON_GetObjectItemCaseSensitive(snap, "settings");
    if (settings) system_apply_settings(settings);
    cJSON_Delete(snap);
    return true;
}

bool system_validate_menu(const cJSON *menu, char *field, size_t field_sz,
                          char *msg, size_t msg_sz)
{
    return config_validate_menu(menu, field, field_sz, msg, msg_sz);
}

static void build_menu_tree(cJSON *arr, const char *parent, const cJSON *order)
{
    /* default order first, overridden by prioritized order array */
    const config_menu_item_t *items = NULL;
    size_t count = 0;
    items = config_menu_items(&count);
    /* collect children default order */
    const char *prio[32];
    int prio_n = 0;
    if (order && cJSON_IsObject(order)) {
        const cJSON *arr_order = cJSON_GetObjectItemCaseSensitive(order, parent);
        if (arr_order && cJSON_IsArray(arr_order)) {
            for (const cJSON *it = arr_order->child; it && prio_n < 32; it = it->next) {
                if (cJSON_IsString(it)) prio[prio_n++] = it->valuestring;
            }
        }
    }
    bool emitted[64] = {0};
    for (int phase = 0; phase < 2; phase++) {
        for (size_t pi = 0; pi < (phase == 0 ? (size_t)prio_n : count); pi++) {
            const config_menu_item_t *item = NULL;
            if (phase == 0) {
                for (size_t i = 0; i < count; i++) {
                    if (strcmp(items[i].id, prio[pi]) == 0) {
                        item = &items[i];
                        break;
                    }
                }
            } else {
                item = &items[pi];
            }
            if (!item || strcmp(item->parent, parent) != 0) continue;
            size_t idx = (size_t)(item - items);
            if (idx >= 64 || emitted[idx]) continue;
            emitted[idx] = true;
            cJSON *node = cJSON_CreateObject();
            if (!node) return;
            cJSON_AddStringToObject(node, "id", item->id);
            cJSON_AddStringToObject(node, "label", item->label);
            cJSON_AddStringToObject(node, "type", item->is_group ? "group" : "page");
            cJSON_AddBoolToObject(node, "fixedVisible", item->fixed_visible);
            if (item->is_group) {
                cJSON *children = cJSON_CreateArray();
                build_menu_tree(children, item->id, order);
                cJSON_AddItemToObject(node, "children", children);
            }
            cJSON_AddItemToArray(arr, node);
        }
    }
}

static cJSON *menu_defaults_object(void)
{
    cJSON *d = cJSON_CreateObject();
    if (!d) return NULL;
    cJSON_AddStringToObject(d, "home", "/overview");
    cJSON_AddItemToObject(d, "hidden", cJSON_CreateArray());
    cJSON_AddItemToObject(d, "order", cJSON_CreateObject());
    return d;
}

cJSON *system_menu_defaults_json(void)
{
    return menu_defaults_object();
}

cJSON *system_menu_json(void)
{
    cJSON *out = cJSON_CreateObject();
    if (!out) return NULL;
    cJSON *snap = config_store_get_snapshot();
    cJSON *menu = snap ? cJSON_GetObjectItemCaseSensitive(snap, "menu") : NULL;
    cJSON *defaults = menu_defaults_object();
    const cJSON *home = menu ? cJSON_GetObjectItemCaseSensitive(menu, "home") : NULL;
    const cJSON *hidden = menu ? cJSON_GetObjectItemCaseSensitive(menu, "hidden") : NULL;
    const cJSON *order = menu ? cJSON_GetObjectItemCaseSensitive(menu, "order") : NULL;

    cJSON_AddStringToObject(out, "home", (home && cJSON_IsString(home)) ? home->valuestring : "/overview");
    cJSON_AddItemToObject(out, "hidden", hidden && cJSON_IsArray(hidden) ?
                         cJSON_Duplicate(hidden, true) : cJSON_CreateArray());
    cJSON_AddItemToObject(out, "order", order && cJSON_IsObject(order) ?
                         cJSON_Duplicate(order, true) : cJSON_CreateObject());
    if (defaults) cJSON_AddItemToObject(out, "defaults", defaults);
    cJSON *tree = cJSON_CreateArray();
    build_menu_tree(tree, "/", order && cJSON_IsObject(order) ? order : NULL);
    cJSON_AddItemToObject(out, "tree", tree);
    if (snap) cJSON_Delete(snap);
    return out;
}

/* ------------------------------------------------------------------------- */
/* Status                                                                    */
/* ------------------------------------------------------------------------- */

static const char *reset_reason_str(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON:    return "POWERON";
    case ESP_RST_SW:         return "SW";
    case ESP_RST_PANIC:      return "PANIC";
    case ESP_RST_INT_WDT:    return "INT_WDT";
    case ESP_RST_TASK_WDT:   return "TASK_WDT";
    case ESP_RST_WDT:        return "WDT";
    case ESP_RST_DEEPSLEEP:  return "DEEPSLEEP";
    case ESP_RST_BROWNOUT:   return "BROWNOUT";
    case ESP_RST_SDIO:       return "SDIO";
    case ESP_RST_USB:        return "USB";
    case ESP_RST_JTAG:       return "JTAG";
    case ESP_RST_EFUSE:      return "EFUSE";
    case ESP_RST_PWR_GLITCH: return "PWR_GLITCH";
    case ESP_RST_CPU_LOCKUP: return "CPU_LOCKUP";
    default:                 return "UNKNOWN";
    }
}

static const char *chip_model_str(esp_chip_model_t model)
{
    switch (model) {
    case CHIP_ESP32:   return "ESP32";
    case CHIP_ESP32S2: return "ESP32-S2";
    case CHIP_ESP32S3: return "ESP32-S3";
    case CHIP_ESP32C3: return "ESP32-C3";
    case CHIP_ESP32C2: return "ESP32-C2";
    case CHIP_ESP32C6: return "ESP32-C6";
    case CHIP_ESP32H2: return "ESP32-H2";
    case CHIP_ESP32P4: return "ESP32-P4";
    default:           return "ESP32-?";
    }
}

static int current_free_sockets(void)
{
    int free_s = CONFIG_LWIP_MAX_SOCKETS - 3;
    if (s_socket_provider) {
        free_s = s_socket_provider(s_socket_arg);
    }
    if (free_s < 0) free_s = 0;
    if (free_s > CONFIG_LWIP_MAX_SOCKETS) free_s = CONFIG_LWIP_MAX_SOCKETS;
    return free_s;
}

static void add_capabilities(cJSON *root)
{
    cJSON *cap = cJSON_CreateObject();
    if (!cap) return;
    cJSON_AddBoolToObject(cap, "ota", true);
    cJSON_AddBoolToObject(cap, "rgb", YB_BOARD_HAS_RGB != 0);
    cJSON_AddBoolToObject(cap, "temperature", YB_BOARD_HAS_TEMP_SENSOR != 0);
    cJSON_AddNumberToObject(cap, "maxSessions", YB_BOARD_MAX_SESSIONS);
    cJSON_AddNumberToObject(cap, "maxRules", YB_BOARD_MAX_RULES);
    cJSON_AddNumberToObject(cap, "maxEnabledRules", YB_BOARD_MAX_ENABLED_RULES);
    cJSON_AddNumberToObject(cap, "maxTasks", YB_BOARD_MAX_TASKS);
    cJSON_AddNumberToObject(cap, "maxLogs", YB_BOARD_MAX_LOGS);
    cJSON_AddItemToObject(root, "capabilities", cap);
}

static void add_ota_slots(cJSON *root)
{
    cJSON *slots = cJSON_CreateArray();
    const esp_partition_t *running = esp_ota_get_running_partition();
    for (int i = 0; i < 2; i++) {
        esp_partition_subtype_t sub = i == 0 ? ESP_PARTITION_SUBTYPE_APP_OTA_0 : ESP_PARTITION_SUBTYPE_APP_OTA_1;
        const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_APP, sub, NULL);
        if (!p) continue;
        cJSON *o = cJSON_CreateObject();
        if (!o) continue;
        cJSON_AddStringToObject(o, "label", p->label);
        cJSON_AddNumberToObject(o, "address", (double)p->address);
        cJSON_AddNumberToObject(o, "size", (double)p->size);
        cJSON_AddBoolToObject(o, "running", running && running->address == p->address);
        esp_app_desc_t desc;
        if (esp_ota_get_partition_description(p, &desc) == ESP_OK) {
            cJSON_AddStringToObject(o, "version", desc.version);
            cJSON_AddStringToObject(o, "projectName", desc.project_name);
        } else {
            cJSON_AddNullToObject(o, "version");
        }
        cJSON_AddItemToArray(slots, o);
    }
    cJSON_AddItemToObject(root, "otaSlots", slots);
}

cJSON *system_status_json(void)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) return NULL;
    const esp_app_desc_t *desc = esp_app_get_description();
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    uint32_t flash = 0;
    esp_flash_get_size(NULL, &flash);
    size_t psram = 0;
#if YB_BOARD_HAS_PSRAM
    if (esp_psram_is_initialized()) psram = esp_psram_get_size();
#endif
    char rev[16];
    snprintf(rev, sizeof(rev), "v%u.%u", ci.revision / 100, ci.revision % 100);

    cJSON_AddStringToObject(root, "boardId", YB_BOARD_ID);
    cJSON_AddStringToObject(root, "target", YB_BOARD_TARGET);
    cJSON_AddStringToObject(root, "projectName", desc ? desc->project_name : "");
    cJSON_AddStringToObject(root, "layoutId", YB_BOARD_LAYOUT_ID);
    cJSON_AddStringToObject(root, "chipModel", chip_model_str(ci.model));
    cJSON_AddStringToObject(root, "chipRevision", rev);
    cJSON_AddNumberToObject(root, "chipRevisionNum", ci.revision);
    cJSON_AddNumberToObject(root, "flashBytes", (double)flash);
    cJSON_AddNumberToObject(root, "psramBytes", (double)psram);
    cJSON_AddStringToObject(root, "firmwareVersion", desc ? desc->version : "");
    cJSON_AddStringToObject(root, "idfVersion", esp_get_idf_version());
    cJSON_AddStringToObject(root, "resetReason", reset_reason_str(esp_reset_reason()));
    cJSON_AddNumberToObject(root, "uptimeMs", (double)(esp_timer_get_time() / 1000));
    cJSON_AddBoolToObject(root, "hardwareOk", s_hw_ok);
    cJSON *issues = cJSON_CreateArray();
    for (int i = 0; i < s_hw_issue_count; i++) {
        cJSON_AddItemToArray(issues, cJSON_CreateString(s_hw_issues[i]));
    }
    cJSON_AddItemToObject(root, "hardwareIssues", issues);
    add_capabilities(root);

    cJSON *flash_obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(flash_obj, "sizeBytes", (double)flash);
    add_ota_slots(flash_obj);
    cJSON_AddItemToObject(root, "flash", flash_obj);

    cJSON *heap = cJSON_CreateObject();
    cJSON_AddNumberToObject(heap, "internalTotal", (double)heap_caps_get_total_size(INTERNAL_HEAP_CAPS));
    cJSON_AddNumberToObject(heap, "internalFree", (double)heap_caps_get_free_size(INTERNAL_HEAP_CAPS));
    cJSON_AddNumberToObject(heap, "internalMinFree", (double)heap_caps_get_minimum_free_size(INTERNAL_HEAP_CAPS));
    cJSON_AddNumberToObject(heap, "internalLargest", (double)heap_caps_get_largest_free_block(INTERNAL_HEAP_CAPS));
    cJSON_AddNumberToObject(heap, "psramTotal", (double)heap_caps_get_total_size(MALLOC_CAP_SPIRAM));
    cJSON_AddNumberToObject(heap, "psramFree", (double)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    cJSON_AddItemToObject(root, "heap", heap);

    cJSON *sock = cJSON_CreateObject();
    cJSON_AddNumberToObject(sock, "limit", CONFIG_LWIP_MAX_SOCKETS);
    cJSON_AddNumberToObject(sock, "free", current_free_sockets());
    cJSON_AddItemToObject(root, "sockets", sock);

    cJSON *cfg = cJSON_CreateObject();
    cJSON_AddNumberToObject(cfg, "revision", config_store_revision());
    cJSON_AddBoolToObject(cfg, "recovery", config_store_is_recovery());
    cJSON_AddBoolToObject(cfg, "accountRecoveryRequired", auth_account_corrupt());
    cJSON_AddItemToObject(root, "config", cfg);

    cJSON *prot = cJSON_CreateObject();
    cJSON_AddBoolToObject(prot, "active", s_protect_active);
    if (s_protect_reason[0]) cJSON_AddStringToObject(prot, "reason", s_protect_reason);
    else cJSON_AddNullToObject(prot, "reason");
    cJSON_AddBoolToObject(prot, "maintenanceLock", s_maintenance_lock);
    cJSON_AddItemToObject(root, "protection", prot);

    cJSON_AddItemToObject(root, "time", system_time_status_json());
    cJSON_AddNullToObject(root, "temperature");

    cJSON *logs = cJSON_CreateObject();
    cJSON_AddNumberToObject(logs, "capacity", YB_BOARD_MAX_LOGS);
    cJSON_AddNumberToObject(logs, "maxBytes", YB_BOARD_LOG_MAX_BYTES);
    cJSON_AddItemToObject(root, "logs", logs);

    cJSON *snap = config_store_get_snapshot();
    if (snap) {
        const cJSON *settings = cJSON_GetObjectItemCaseSensitive(snap, "settings");
        const cJSON *name = settings ? cJSON_GetObjectItemCaseSensitive(settings, "deviceName") : NULL;
        cJSON_AddStringToObject(root, "deviceName", (name && cJSON_IsString(name)) ? name->valuestring : "YeeBox");
        cJSON_Delete(snap);
    }

    for (int i = 0; i < MAX_PROVIDERS; i++) {
        if (s_status_providers[i].fn) {
            s_status_providers[i].fn(root, s_status_providers[i].arg);
        }
    }
    return root;
}

/* ------------------------------------------------------------------------- */
/* Protection                                                                */
/* ------------------------------------------------------------------------- */

static bool metrics_tool_ok(uint32_t free_sz, uint32_t largest, int sock_free, char *why, size_t why_sz)
{
    if (free_sz < TOOL_MIN_FREE) {
        if (why) snprintf(why, why_sz, "内部堆不足");
        return false;
    }
    if (largest < TOOL_MIN_LARGEST) {
        if (why) snprintf(why, why_sz, "最大连续块不足");
        return false;
    }
    if (sock_free <= TOOL_MAX_SOCK_FREE) {
        if (why) snprintf(why, why_sz, "空闲 socket 不足");
        return false;
    }
    return true;
}

static bool metrics_session_ok(uint32_t free_sz, uint32_t largest, int sock_free)
{
    return !(free_sz < SESSION_MIN_FREE || largest < SESSION_MIN_LARGEST ||
             sock_free <= SESSION_MAX_SOCK_FREE);
}

static void protection_task(void *arg)
{
    (void)arg;
    int64_t good_since = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        if (s_retry_cb) s_retry_cb();
        uint32_t free_sz = heap_caps_get_free_size(INTERNAL_HEAP_CAPS);
        uint32_t largest = heap_caps_get_largest_free_block(INTERNAL_HEAP_CAPS);
        int sock_free = current_free_sockets();
        int64_t now = esp_timer_get_time() / 1000;
        char why[64] = {0};
        bool tool_ok = metrics_tool_ok(free_sz, largest, sock_free, why, sizeof(why));
        if (!s_protect_active) {
            if (!tool_ok) {
                s_protect_active = true;
                strlcpy(s_protect_reason, why, sizeof(s_protect_reason));
                good_since = 0;
                ESP_LOGW(TAG, "resource protection ON: %s (free=%lu largest=%lu sockets=%d)",
                         why, (unsigned long)free_sz, (unsigned long)largest, sock_free);
                syslog_add(ESP_LOG_WARN, "system", "resource_protection_on", "LOW_RESOURCE",
                           "", "", -1, why);
            }
        } else {
            bool exit_ok = free_sz >= EXIT_MIN_FREE && largest >= EXIT_MIN_LARGEST &&
                           sock_free >= EXIT_MIN_SOCK_FREE;
            if (exit_ok) {
                if (good_since == 0) good_since = now;
                if (now - good_since >= 10000) {
                    s_protect_active = false;
                    s_protect_reason[0] = '\0';
                    ESP_LOGI(TAG, "resource protection OFF (free=%lu largest=%lu sockets=%d)",
                             (unsigned long)free_sz, (unsigned long)largest, sock_free);
                    syslog_add(ESP_LOG_INFO, "system", "resource_protection_off", "OK",
                               "", "", -1, NULL);
                }
            } else {
                good_since = 0;
            }
        }
    }
}

bool system_protection_active(void) { return s_protect_active; }
bool system_maintenance_lock(void) { return s_maintenance_lock; }
void system_set_maintenance_lock(bool locked) { s_maintenance_lock = locked; }

bool system_can_start_tool(void)
{
    if (s_maintenance_lock) return false;
    if (s_protect_active) return false;
    return metrics_tool_ok(heap_caps_get_free_size(INTERNAL_HEAP_CAPS),
                           heap_caps_get_largest_free_block(INTERNAL_HEAP_CAPS),
                           current_free_sockets(), NULL, 0);
}

bool system_can_start_session(void)
{
    if (s_maintenance_lock) return false;
    return metrics_session_ok(heap_caps_get_free_size(INTERNAL_HEAP_CAPS),
                              heap_caps_get_largest_free_block(INTERNAL_HEAP_CAPS),
                              current_free_sockets());
}

bool system_can_run_selftest(void)
{
    if (s_maintenance_lock || s_protect_active) return false;
    if (s_session_provider && s_session_provider(s_session_arg) > 0) return false;
    return system_can_start_tool();
}

/* ------------------------------------------------------------------------- */
/* Selftest                                                                  */
/* ------------------------------------------------------------------------- */

typedef struct {
    bool ok;
    uint32_t block_kb;
    double fill_mbps;
    double copy_mbps;
    bool verified;
} bench_t;

static bench_t run_bench(uint32_t caps, size_t bytes, yb_job_t *job)
{
    bench_t r = { .ok = false, .block_kb = (uint32_t)(bytes / 1024) };
    uint8_t *src = heap_caps_malloc(bytes, caps | MALLOC_CAP_8BIT);
    uint8_t *dst = heap_caps_malloc(bytes, caps | MALLOC_CAP_8BIT);
    if (!src || !dst) {
        if (src) heap_caps_free(src);
        if (dst) heap_caps_free(dst);
        return r;
    }
    memset(src, 0x11, bytes);
    memset(dst, 0x22, bytes);
    if (job_cancelled(job)) {
        heap_caps_free(src);
        heap_caps_free(dst);
        return r;
    }
    int64_t t0 = esp_timer_get_time();
    memset(src, 0xA5, bytes);
    int64_t t1 = esp_timer_get_time();
    memcpy(dst, src, bytes);
    int64_t t2 = esp_timer_get_time();
    r.ok = true;
    r.fill_mbps = (t1 > t0) ? ((double)bytes / (double)(t1 - t0)) : 0;
    r.copy_mbps = (t2 > t1) ? ((double)bytes / (double)(t2 - t1)) : 0;
    r.verified = (memcmp(dst, src, bytes) == 0);
    heap_caps_free(src);
    heap_caps_free(dst);
    return r;
}

void system_selftest_job_fn(yb_job_t *job)
{
    job_set_phase(job, "psram");
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        job_set_error(job, "LOW_RESOURCE", "内存不足", false);
        return;
    }
    cJSON *ps = cJSON_AddObjectToObject(root, "psram");
    bool has_psram = false;
#if YB_BOARD_HAS_PSRAM
    has_psram = true;
#endif
    if (has_psram) {
        bench_t b = run_bench(MALLOC_CAP_SPIRAM, 512 * 1024, job);
        cJSON_AddBoolToObject(ps, "supported", true);
        cJSON_AddBoolToObject(ps, "ok", b.ok);
        cJSON_AddNumberToObject(ps, "blockKb", b.block_kb);
        cJSON_AddNumberToObject(ps, "fillMbps", b.fill_mbps);
        cJSON_AddNumberToObject(ps, "copyMbps", b.copy_mbps);
        cJSON_AddBoolToObject(ps, "verified", b.verified);
    } else {
        cJSON_AddBoolToObject(ps, "supported", false);
        cJSON_AddBoolToObject(ps, "ok", false);
    }
    if (job_cancelled(job)) {
        cJSON_Delete(root);
        return;
    }
    job_set_phase(job, "internal");
    bench_t bi = run_bench(MALLOC_CAP_INTERNAL, 32 * 1024, job);
    cJSON *in = cJSON_AddObjectToObject(root, "internal");
    cJSON_AddBoolToObject(in, "ok", bi.ok);
    cJSON_AddNumberToObject(in, "blockKb", bi.block_kb);
    cJSON_AddNumberToObject(in, "fillMbps", bi.fill_mbps);
    cJSON_AddNumberToObject(in, "copyMbps", bi.copy_mbps);
    cJSON_AddBoolToObject(in, "verified", bi.verified);
    cJSON_AddNumberToObject(root, "heapInternalFree",
                            (double)heap_caps_get_free_size(INTERNAL_HEAP_CAPS));
    cJSON_AddNumberToObject(root, "heapInternalLargest",
                            (double)heap_caps_get_largest_free_block(INTERNAL_HEAP_CAPS));
    job_set_phase(job, "done");
    job_set_result(job, root);
}

char *system_selftest_submit(void)
{
    if (!system_can_run_selftest()) return NULL;
    yb_job_t *job = jobs_submit("selftest", system_selftest_job_fn, NULL, 0, NULL, NULL);
    if (!job) return NULL;
    return strdup(job_id(job));
}

/* ------------------------------------------------------------------------- */
/* Backup / restore                                                          */
/* ------------------------------------------------------------------------- */

cJSON *system_backup_json(void)
{
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return NULL;
    cJSON *out = cJSON_CreateObject();
    if (!out) {
        cJSON_Delete(snap);
        return NULL;
    }
    cJSON_AddNumberToObject(out, "schemaVersion", 2);
    time_t now = system_time_now();
    char iso[24] = {0};
    system_time_format_iso(now, iso, sizeof(iso));
    if (iso[0]) cJSON_AddStringToObject(out, "exportedAt", iso);
    else cJSON_AddNullToObject(out, "exportedAt");

    cJSON_AddItemToObject(out, "settings",
                          cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(snap, "settings"), true));
    cJSON_AddItemToObject(out, "menu",
                          cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(snap, "menu"), true));

    const cJSON *tunnel = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
    cJSON *tb = cJSON_CreateObject();
    /* Identity/token are never exported; host/port/tls are fixed constants. */
    static const char *const tfields[] = { "maxSessions", "extraTargetCidrs" };
    for (size_t i = 0; i < sizeof(tfields) / sizeof(tfields[0]); i++) {
        const cJSON *v = tunnel ? cJSON_GetObjectItemCaseSensitive(tunnel, tfields[i]) : NULL;
        if (v) {
            cJSON_AddItemToObject(tb, tfields[i], cJSON_Duplicate(v, true));
        }
    }
    cJSON_AddItemToObject(out, "tunnel", tb);

    cJSON *rules = cJSON_CreateArray();
    const cJSON *srules = cJSON_GetObjectItemCaseSensitive(snap, "rules");
    for (const cJSON *r = srules ? srules->child : NULL; r; r = r->next) {
        cJSON *copy = cJSON_Duplicate(r, true);
        if (!copy) continue;
        cJSON_ReplaceItemInObjectCaseSensitive(copy, "enabled", cJSON_CreateBool(false));
        cJSON_AddItemToArray(rules, copy);
    }
    cJSON_AddItemToObject(out, "rules", rules);

    cJSON *tasks = cJSON_CreateArray();
    const cJSON *stasks = cJSON_GetObjectItemCaseSensitive(snap, "tasks");
    for (const cJSON *t = stasks ? stasks->child : NULL; t; t = t->next) {
        cJSON *copy = cJSON_Duplicate(t, true);
        if (!copy) continue;
        cJSON_ReplaceItemInObjectCaseSensitive(copy, "enabled", cJSON_CreateBool(false));
        cJSON_AddItemToArray(tasks, copy);
    }
    cJSON_AddItemToObject(out, "tasks", tasks);
    cJSON_Delete(snap);
    return out;
}

/* Builds a candidate snapshot from current + backup; validates it. */
static cJSON *build_restore_candidate(const cJSON *backup, bool *ok,
                                      char *err_code, size_t code_sz,
                                      char *err_field, size_t field_sz,
                                      char *err_msg, size_t msg_sz)
{
    *ok = false;
    if (err_code && code_sz) err_code[0] = '\0';
    if (err_field && field_sz) err_field[0] = '\0';
    if (err_msg && msg_sz) err_msg[0] = '\0';
    if (!backup || !cJSON_IsObject(backup)) {
        if (err_code && code_sz) strlcpy(err_code, "BACKUP_INVALID", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "备份内容无效", msg_sz);
        return NULL;
    }
    static const char *const fields[] = {
        "schemaVersion", "exportedAt", "settings", "menu", "tunnel", "rules", "tasks",
    };
    char bad[32] = {0};
    for (const cJSON *c = backup->child; c; c = c->next) {
        bool found = false;
        for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            if (strcmp(c->string, fields[i]) == 0) { found = true; break; }
        }
        if (!found) {
            if (err_code && code_sz) strlcpy(err_code, "BACKUP_INVALID", code_sz);
            if (err_field && field_sz) strlcpy(err_field, c->string, field_sz);
            if (err_msg && msg_sz) strlcpy(err_msg, "备份包含未知字段", msg_sz);
            return NULL;
        }
    }
    const cJSON *sv = cJSON_GetObjectItemCaseSensitive(backup, "schemaVersion");
    if (!sv || !cJSON_IsNumber(sv) || (sv->valueint != 1 && sv->valueint != 2)) {
        if (err_code && code_sz) strlcpy(err_code, "BACKUP_INVALID", code_sz);
        if (err_field && field_sz) strlcpy(err_field, "schemaVersion", field_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "备份版本不受支持", msg_sz);
        return NULL;
    }
    bool backup_v1 = sv->valueint == 1;
    const cJSON *bsettings = cJSON_GetObjectItemCaseSensitive(backup, "settings");
    const cJSON *bmenu = cJSON_GetObjectItemCaseSensitive(backup, "menu");
    const cJSON *btunnel = cJSON_GetObjectItemCaseSensitive(backup, "tunnel");
    const cJSON *brules = cJSON_GetObjectItemCaseSensitive(backup, "rules");
    const cJSON *btasks = cJSON_GetObjectItemCaseSensitive(backup, "tasks");
    if (!bsettings || !bmenu || !btunnel || !brules || !btasks) {
        if (err_code && code_sz) strlcpy(err_code, "BACKUP_INVALID", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "备份缺少必要字段", msg_sz);
        return NULL;
    }
    cJSON *cur = config_store_get_snapshot();
    if (!cur) {
        if (err_code && code_sz) strlcpy(err_code, "INTERNAL_ERROR", code_sz);
        return NULL;
    }
    cJSON *cand = cJSON_Duplicate(cur, true);
    cJSON_Delete(cur);
    if (!cand) {
        if (err_code && code_sz) strlcpy(err_code, "LOW_RESOURCE", code_sz);
        return NULL;
    }
    cJSON_ReplaceItemInObjectCaseSensitive(cand, "settings", cJSON_Duplicate(bsettings, true));
    cJSON_ReplaceItemInObjectCaseSensitive(cand, "menu", cJSON_Duplicate(bmenu, true));

    /* tunnel: non-sensitive params only, disabled, no binding */
    cJSON *nt = cJSON_CreateObject();
    if (!nt) {
        cJSON_Delete(cand);
        if (err_code && code_sz) strlcpy(err_code, "LOW_RESOURCE", code_sz);
        return NULL;
    }
    cJSON_AddBoolToObject(nt, "enabled", false);
    /* Fixed endpoint; never import old server/identity fields from backup. */
    cJSON_AddStringToObject(nt, "host", YB_TUNNEL_SERVER_HOST);
    cJSON_AddNumberToObject(nt, "port", YB_TUNNEL_SERVER_PORT);
    cJSON_AddStringToObject(nt, "tlsServerName", YB_TUNNEL_SERVER_TLS_NAME);
    cJSON_AddStringToObject(nt, "deviceId", "");
    static const char *const tfields[] = { "maxSessions", "extraTargetCidrs" };
    for (size_t i = 0; i < sizeof(tfields) / sizeof(tfields[0]); i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(btunnel, tfields[i]);
        if (v) cJSON_AddItemToObject(nt, tfields[i], cJSON_Duplicate(v, true));
    }
    cJSON_AddStringToObject(nt, "boundProfileId", "");
    cJSON_AddStringToObject(nt, "boundPrefix", "");
    /* Network binding is never exported; an imported config must be reviewed
     * by an administrator before tunneling can resume. */
    cJSON_AddBoolToObject(nt, "bindReviewRequired", true);
    config_normalize_tunnel(nt);
    cJSON_ReplaceItemInObjectCaseSensitive(cand, "tunnel", nt);

    int max_sessions = YB_BOARD_MAX_SESSIONS;
    const cJSON *jms = cJSON_GetObjectItemCaseSensitive(nt, "maxSessions");
    if (jms && cJSON_IsNumber(jms)) {
        double d = jms->valuedouble;
        if (d >= 1 && d <= YB_BOARD_MAX_SESSIONS) max_sessions = (int)d;
    }

    if (!cJSON_IsArray(brules) || !cJSON_IsArray(btasks)) {
        cJSON_Delete(cand);
        if (err_code && code_sz) strlcpy(err_code, "BACKUP_INVALID", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "备份规则或任务格式无效", msg_sz);
        return NULL;
    }
    cJSON *nrules = cJSON_CreateArray();
    for (const cJSON *r = brules->child; r; r = r->next) {
        cJSON *copy = NULL;
        if (backup_v1) {
            /* v1 rules carried public/port/ACL fields; keep safe forwarding
             * fields only, old rules remain disabled. */
            copy = cJSON_CreateObject();
            if (!copy) continue;
            const char *keep[] = { "id", "name", "serviceType", "targetHost", "targetPort",
                                   "maxSessions", "connectTimeoutMs", "idleTimeoutSec",
                                   "bandwidthKbps" };
            for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
                const cJSON *v = cJSON_GetObjectItemCaseSensitive(r, keep[i]);
                if (v) cJSON_AddItemToObject(copy, keep[i], cJSON_Duplicate(v, true));
            }
            const cJSON *idj = cJSON_GetObjectItemCaseSensitive(copy, "id");
            if (!cJSON_GetObjectItemCaseSensitive(copy, "name")) {
                char auto_name[48];
                const char *rid = (idj && cJSON_IsString(idj)) ? idj->valuestring : "rule";
                snprintf(auto_name, sizeof(auto_name), "规则 %s", rid);
                cJSON_AddStringToObject(copy, "name", auto_name);
            }
            if (!cJSON_GetObjectItemCaseSensitive(copy, "serviceType")) {
                cJSON_AddStringToObject(copy, "serviceType", "tcp");
            }
            cJSON_AddStringToObject(copy, "subdomain", "");
            const cJSON *svc = cJSON_GetObjectItemCaseSensitive(copy, "serviceType");
            if (svc && cJSON_IsString(svc) && strcmp(svc->valuestring, "https") == 0) {
                const cJSON *th = cJSON_GetObjectItemCaseSensitive(copy, "targetHost");
                cJSON_AddStringToObject(copy, "tlsName",
                                        (th && cJSON_IsString(th)) ? th->valuestring : "");
            }
        } else {
            copy = cJSON_Duplicate(r, true);
        }
        if (!copy) continue;
        cJSON_ReplaceItemInObjectCaseSensitive(copy, "enabled", cJSON_CreateBool(false));
        config_normalize_rule(copy, max_sessions);
        cJSON_AddItemToArray(nrules, copy);
    }
    cJSON_ReplaceItemInObjectCaseSensitive(cand, "rules", nrules);

    cJSON *ntasks = cJSON_CreateArray();
    for (const cJSON *t = btasks->child; t; t = t->next) {
        cJSON *copy = cJSON_Duplicate(t, true);
        if (!copy) continue;
        cJSON_ReplaceItemInObjectCaseSensitive(copy, "enabled", cJSON_CreateBool(false));
        config_normalize_task(copy);
        cJSON_AddItemToArray(ntasks, copy);
    }
    cJSON_ReplaceItemInObjectCaseSensitive(cand, "tasks", ntasks);

    char code[40] = {0}, fld[48] = {0}, msg[160] = {0};
    if (!config_validate_snapshot(cand, code, sizeof(code), fld, sizeof(fld),
                                  msg, sizeof(msg))) {
        if (err_code && code_sz) strlcpy(err_code, code[0] ? code : "BACKUP_INVALID", code_sz);
        if (err_field && field_sz) strlcpy(err_field, fld, field_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, msg, msg_sz);
        cJSON_Delete(cand);
        return NULL;
    }
    *ok = true;
    return cand;
}

bool system_validate_backup(const cJSON *backup, char *msg, size_t msg_sz)
{
    bool ok = false;
    char code[40] = {0}, fld[48] = {0}, emsg[160] = {0};
    cJSON *cand = build_restore_candidate(backup, &ok, code, sizeof(code),
                                          fld, sizeof(fld), emsg, sizeof(emsg));
    if (cand) cJSON_Delete(cand);
    if (!ok && msg && msg_sz) strlcpy(msg, emsg[0] ? emsg : "备份校验失败", msg_sz);
    return ok;
}

static void add_diff(cJSON *diff, const char *path, const cJSON *from, const cJSON *to)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return;
    cJSON_AddStringToObject(o, "path", path);
    if (from) cJSON_AddItemToObject(o, "from", cJSON_Duplicate(from, true));
    else cJSON_AddNullToObject(o, "from");
    if (to) cJSON_AddItemToObject(o, "to", cJSON_Duplicate(to, true));
    else cJSON_AddNullToObject(o, "to");
    cJSON_AddItemToArray(diff, o);
}

static bool json_equal(const cJSON *a, const cJSON *b)
{
    if (!a && !b) return true;
    if (!a || !b) return false;
    char *sa = cJSON_PrintUnformatted(a);
    char *sb = cJSON_PrintUnformatted(b);
    bool eq = sa && sb && strcmp(sa, sb) == 0;
    if (sa) cJSON_free(sa);
    if (sb) cJSON_free(sb);
    return eq;
}

static void diff_object(cJSON *diff, const char *prefix, const cJSON *a, const cJSON *b)
{
    /* union of keys */
    const cJSON *ca;
    for (ca = a ? a->child : NULL; ca; ca = ca->next) {
        const cJSON *cb = cJSON_GetObjectItemCaseSensitive(b, ca->string);
        if (!json_equal(ca, cb)) {
            char path[96];
            snprintf(path, sizeof(path), "%s.%s", prefix, ca->string);
            add_diff(diff, path, ca, cb);
        }
    }
    for (const cJSON *cb = b ? b->child : NULL; cb; cb = cb->next) {
        if (!cJSON_GetObjectItemCaseSensitive(a, cb->string)) {
            char path[96];
            snprintf(path, sizeof(path), "%s.%s", prefix, cb->string);
            add_diff(diff, path, NULL, cb);
        }
    }
}

static void diff_id_array(cJSON *diff, const char *prefix, const cJSON *a, const cJSON *b)
{
    for (const cJSON *ca = a ? a->child : NULL; ca; ca = ca->next) {
        const cJSON *ida = cJSON_GetObjectItemCaseSensitive(ca, "id");
        const cJSON *match = NULL;
        for (const cJSON *cb = b ? b->child : NULL; cb; cb = cb->next) {
            const cJSON *idb = cJSON_GetObjectItemCaseSensitive(cb, "id");
            if (ida && idb && cJSON_IsString(ida) && cJSON_IsString(idb) &&
                strcmp(ida->valuestring, idb->valuestring) == 0) {
                match = cb;
                break;
            }
        }
        if (!match || !json_equal(ca, match)) {
            char path[96];
            snprintf(path, sizeof(path), "%s.%s", prefix,
                     (ida && cJSON_IsString(ida)) ? ida->valuestring : "?");
            add_diff(diff, path, ca, match);
        }
    }
    for (const cJSON *cb = b ? b->child : NULL; cb; cb = cb->next) {
        const cJSON *idb = cJSON_GetObjectItemCaseSensitive(cb, "id");
        bool found = false;
        for (const cJSON *ca = a ? a->child : NULL; ca; ca = ca->next) {
            const cJSON *ida = cJSON_GetObjectItemCaseSensitive(ca, "id");
            if (ida && idb && cJSON_IsString(ida) && cJSON_IsString(idb) &&
                strcmp(ida->valuestring, idb->valuestring) == 0) {
                found = true;
                break;
            }
        }
        if (!found) {
            char path[96];
            snprintf(path, sizeof(path), "%s.%s", prefix,
                     (idb && cJSON_IsString(idb)) ? idb->valuestring : "?");
            add_diff(diff, path, NULL, cb);
        }
    }
}

cJSON *system_restore_dry_run(const cJSON *backup)
{
    cJSON *out = cJSON_CreateObject();
    if (!out) return NULL;
    bool ok = false;
    char code[40] = {0}, fld[48] = {0}, emsg[160] = {0};
    cJSON *cand = build_restore_candidate(backup, &ok, code, sizeof(code),
                                          fld, sizeof(fld), emsg, sizeof(emsg));
    cJSON_AddBoolToObject(out, "valid", ok);
    if (!ok) {
        cJSON *err = cJSON_CreateObject();
        cJSON_AddStringToObject(err, "code", code[0] ? code : "BACKUP_INVALID");
        if (fld[0]) cJSON_AddStringToObject(err, "field", fld);
        cJSON_AddStringToObject(err, "message", emsg[0] ? emsg : "备份校验失败");
        cJSON_AddItemToObject(out, "error", err);
        return out;
    }
    cJSON *cur = config_store_get_snapshot();
    cJSON *diff = cJSON_CreateArray();
    if (cur && cand) {
        diff_object(diff, "settings", cJSON_GetObjectItemCaseSensitive(cur, "settings"),
                    cJSON_GetObjectItemCaseSensitive(cand, "settings"));
        diff_object(diff, "menu", cJSON_GetObjectItemCaseSensitive(cur, "menu"),
                    cJSON_GetObjectItemCaseSensitive(cand, "menu"));
        /* compare non-sensitive tunnel params only */
        cJSON *cur_t = cJSON_GetObjectItemCaseSensitive(cur, "tunnel");
        cJSON *cand_t = cJSON_GetObjectItemCaseSensitive(cand, "tunnel");
        const cJSON *cand_enabled = cJSON_GetObjectItemCaseSensitive(cand_t, "enabled");
        cJSON *cur_view = cJSON_CreateObject();
        cJSON_AddBoolToObject(cur_view, "enabled",
                              cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(cur_t, "enabled")));
        static const char *const tf[] = { "maxSessions", "extraTargetCidrs" };
        cJSON *ct_view = cJSON_CreateObject();
        cJSON_AddBoolToObject(ct_view, "enabled", false);
        for (size_t i = 0; i < sizeof(tf) / sizeof(tf[0]); i++) {
            const cJSON *v1 = cJSON_GetObjectItemCaseSensitive(cur_t, tf[i]);
            const cJSON *v2 = cJSON_GetObjectItemCaseSensitive(cand_t, tf[i]);
            if (v1) cJSON_AddItemToObject(cur_view, tf[i], cJSON_Duplicate(v1, true));
            if (v2) cJSON_AddItemToObject(ct_view, tf[i], cJSON_Duplicate(v2, true));
        }
        (void)cand_enabled;
        diff_object(diff, "tunnel", cur_view, ct_view);
        cJSON_Delete(cur_view);
        cJSON_Delete(ct_view);
        diff_id_array(diff, "rules", cJSON_GetObjectItemCaseSensitive(cur, "rules"),
                      cJSON_GetObjectItemCaseSensitive(cand, "rules"));
        diff_id_array(diff, "tasks", cJSON_GetObjectItemCaseSensitive(cur, "tasks"),
                      cJSON_GetObjectItemCaseSensitive(cand, "tasks"));
    }
    if (cur) cJSON_Delete(cur);
    cJSON_Delete(cand);
    cJSON_AddItemToObject(out, "diff", diff);
    cJSON *missing = cJSON_CreateArray();
    cJSON_AddItemToArray(missing, cJSON_CreateString("tunnelToken"));
    cJSON_AddItemToObject(out, "missingCredentials", missing);
    cJSON *warnings = cJSON_CreateArray();
    cJSON_AddItemToArray(warnings, cJSON_CreateString("恢复后将关闭穿透并停用全部规则与任务"));
    cJSON_AddItemToArray(warnings, cJSON_CreateString("本机 Wi-Fi、管理员账户与管理证书保持不变"));
    cJSON_AddItemToObject(out, "warnings", warnings);
    return out;
}

esp_err_t system_restore_apply(const cJSON *backup, uint32_t expected_rev,
                               uint32_t *new_rev, char *err_code, size_t code_sz,
                               char *err_msg, size_t msg_sz)
{
    bool ok = false;
    char code[40] = {0}, fld[48] = {0}, emsg[160] = {0};
    cJSON *cand = build_restore_candidate(backup, &ok, code, sizeof(code),
                                          fld, sizeof(fld), emsg, sizeof(emsg));
    if (!ok || !cand) {
        if (err_code && code_sz) strlcpy(err_code, code[0] ? code : "BACKUP_INVALID", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, emsg[0] ? emsg : "备份校验失败", msg_sz);
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = config_store_commit(cand, expected_rev, "restore", new_rev,
                                        err_code, code_sz, fld, sizeof(fld),
                                        err_msg, msg_sz);
    cJSON_Delete(cand);
    if (err == ESP_OK) {
        config_store_set_tunnel_token(NULL);
        config_store_discard_staged_token();
    }
    return err;
}

/* ------------------------------------------------------------------------- */
/* Reboot                                                                    */
/* ------------------------------------------------------------------------- */

static void reboot_task(void *arg)
{
    int delay_ms = (int)(intptr_t)arg;
    vTaskDelay(pdMS_TO_TICKS(delay_ms));
    esp_restart();
}

void system_reboot_soon(int delay_ms)
{
    if (delay_ms < 0) delay_ms = 0;
    xTaskCreate(reboot_task, "reboot", 2048, (void *)(intptr_t)delay_ms, 5, NULL);
}
