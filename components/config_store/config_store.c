#include "config_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_timer.h"
#include "esp_random.h"

#include "board_config.h"
#include "yb_protocol.h"

static const char *TAG = "config_store";

#define NS_MAIN         "yb_main"
#define NS_FACTORY      "yb_factory"
#define NS_LEGACY       "panel"
#define KEY_TUNNEL_ID   "tunnel_id"
#define KEY_SLOT_A      "slot_a"
#define KEY_SLOT_B      "slot_b"
#define KEY_ACTIVE      "active"
#define KEY_CREDS       "creds"
#define KEY_MIGRATED    "migrated"
#define KEY_OTA_REC     "ota_rec"

#define REC_MAGIC       0x59424346u /* "YBCF" */
#define REC_HDR_SIZE    16u

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t gen;
    uint32_t len;
    uint32_t crc;
} rec_hdr_t;

typedef struct __attribute__((packed)) {
    uint8_t slot;
    uint32_t gen;
} active_ptr_t;

static SemaphoreHandle_t s_lock;
static cJSON *s_root;
static uint32_t s_revision;
static bool s_recovery;
static bool s_partition_ready;
static int s_active_slot = -1;
static uint32_t s_active_gen;

ESP_EVENT_DEFINE_BASE(YB_EVENT);

/* ------------------------------------------------------------------------- */
/* CRC32 (IEEE 802.3, reflected)                                             */
/* ------------------------------------------------------------------------- */

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    crc = ~crc;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
        }
    }
    return ~crc;
}

/* Forward declaration for credential helpers used during migration/commit. */
static bool json_set_item(cJSON *obj, const char *key, cJSON *item)
{
    if (!obj || !key || !item) {
        if (item) cJSON_Delete(item);
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(obj, key)) {
        if (cJSON_ReplaceItemInObjectCaseSensitive(obj, key, item)) return true;
        cJSON_Delete(item);
        return false;
    }
    if (cJSON_AddItemToObject(obj, key, item)) return true;
    cJSON_Delete(item);
    return false;
}

/* ------------------------------------------------------------------------- */
/* Defaults and validation                                                   */
/* ------------------------------------------------------------------------- */

cJSON *config_store_default_snapshot(void)
{
    char buf[1024];
    snprintf(buf, sizeof(buf),
             "{\"schemaVersion\":%u,\"revision\":0,"
             "\"settings\":{\"deviceName\":\"YeeBox\",\"utcOffsetMin\":480,"
             "\"ntpServers\":[\"pool.ntp.org\"],\"logLevel\":\"info\"},"
             "\"menu\":{\"home\":\"/overview\",\"hidden\":[],\"order\":{}},"
             "\"wifi\":{\"profileId\":\"\",\"networkPrefix\":\"\"},"
             "\"tunnel\":{\"enabled\":false,\"host\":\"%s\",\"port\":%u,"
             "\"tlsServerName\":\"%s\",\"deviceId\":\"\",\"maxSessions\":%d,"
             "\"extraTargetCidrs\":[],\"boundProfileId\":\"\",\"boundPrefix\":\"\","
             "\"bindReviewRequired\":false},"
             "\"rules\":[],\"tasks\":[]}",
             YB_CFG_SCHEMA_VERSION, YB_TUNNEL_SERVER_HOST, YB_TUNNEL_SERVER_PORT,
             YB_TUNNEL_SERVER_TLS_NAME, YB_BOARD_MAX_SESSIONS);
    return cJSON_Parse(buf);
}

static bool is_object(const cJSON *root, const char *name)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(root, name);
    return it && cJSON_IsObject(it);
}

static bool is_array(const cJSON *root, const char *name)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(root, name);
    return it && cJSON_IsArray(it);
}

static bool unique_ids(const cJSON *arr)
{
    const cJSON *a;
    for (a = arr->child; a; a = a->next) {
        const cJSON *ida = cJSON_GetObjectItemCaseSensitive(a, "id");
        if (!ida || !cJSON_IsString(ida) || !yb_valid_id(ida->valuestring)) {
            return false;
        }
        for (const cJSON *b = a->next; b; b = b->next) {
            const cJSON *idb = cJSON_GetObjectItemCaseSensitive(b, "id");
            if (idb && cJSON_IsString(idb) && strcmp(ida->valuestring, idb->valuestring) == 0) {
                return false;
            }
        }
    }
    return true;
}

static bool snapshot_structure_valid(const cJSON *root)
{
    if (!root || !cJSON_IsObject(root)) return false;
    const cJSON *sv = cJSON_GetObjectItemCaseSensitive(root, "schemaVersion");
    const cJSON *rev = cJSON_GetObjectItemCaseSensitive(root, "revision");
    if (!sv || !cJSON_IsNumber(sv) || sv->valueint != (int)YB_CFG_SCHEMA_VERSION) return false;
    if (!rev || !cJSON_IsNumber(rev) || rev->valuedouble < 0) return false;
    if (!is_object(root, "settings") || !is_object(root, "menu") ||
        !is_object(root, "wifi") || !is_object(root, "tunnel") ||
        !is_array(root, "rules") || !is_array(root, "tasks")) {
        return false;
    }
    const cJSON *rules = cJSON_GetObjectItemCaseSensitive(root, "rules");
    const cJSON *tasks = cJSON_GetObjectItemCaseSensitive(root, "tasks");
    if (cJSON_GetArraySize(rules) > YB_BOARD_MAX_RULES) return false;
    if (cJSON_GetArraySize(tasks) > YB_BOARD_MAX_TASKS) return false;
    if (!unique_ids(rules) || !unique_ids(tasks)) return false;
    return true;
}

/* ------------------------------------------------------------------------- */
/* NVS record helpers                                                        */
/* ------------------------------------------------------------------------- */

static esp_err_t open_main(nvs_open_mode_t mode, nvs_handle_t *out)
{
    if (!s_partition_ready) {
        return ESP_ERR_INVALID_STATE;
    }
    return nvs_open_from_partition(YB_CFG_NVS_PARTITION, NS_MAIN, mode, out);
}

static esp_err_t read_blob_alloc(nvs_handle_t h, const char *key, uint8_t **out, size_t *len)
{
    size_t sz = 0;
    esp_err_t err = nvs_get_blob(h, key, NULL, &sz);
    if (err != ESP_OK) return err;
    if (sz == 0 || sz > YB_CFG_MAX_SNAPSHOT_BYTES + REC_HDR_SIZE + 64) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t *buf = malloc(sz);
    if (!buf) return ESP_ERR_NO_MEM;
    size_t got = sz;
    err = nvs_get_blob(h, key, buf, &got);
    if (err != ESP_OK || got != sz) {
        free(buf);
        return err == ESP_OK ? ESP_FAIL : err;
    }
    *out = buf;
    *len = sz;
    return ESP_OK;
}

static cJSON *read_creds_locked(nvs_handle_t h);
static esp_err_t write_creds_locked(nvs_handle_t h, cJSON *creds);

/* Convert a schema v1 snapshot into v2 in memory:
 * - keep settings/menu/wifi/tasks
 * - keep rule id/name/serviceType/target/limits; drop old public/port/ACL
 *   fields; subdomain starts empty; old rules are disabled for safety
 * - fixed server endpoint, ignore old host/port/TLS/deviceId
 * - old tunnel token is cleared from credentials because it may belong to a
 *   different node (done by caller after read). */
static void migrate_snapshot_v1(cJSON *root)
{
    if (!root || !cJSON_IsObject(root)) return;
    cJSON_ReplaceItemInObjectCaseSensitive(root, "schemaVersion", cJSON_CreateNumber(YB_CFG_SCHEMA_VERSION));

    const cJSON *rules = cJSON_GetObjectItemCaseSensitive(root, "rules");
    cJSON *new_rules = cJSON_CreateArray();
    if (new_rules && rules && cJSON_IsArray(rules)) {
        int idx = 0;
        for (const cJSON *r = rules->child; r; r = r->next) {
            if (!cJSON_IsObject(r)) continue;
            cJSON *nr = cJSON_CreateObject();
            if (!nr) continue;
            const char *keep[] = { "id", "name", "serviceType", "targetHost", "targetPort",
                                   "maxSessions", "connectTimeoutMs", "idleTimeoutSec",
                                   "bandwidthKbps" };
            for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
                const cJSON *v = cJSON_GetObjectItemCaseSensitive(r, keep[i]);
                if (v) cJSON_AddItemToObject(nr, keep[i], cJSON_Duplicate(v, true));
            }
            const cJSON *id = cJSON_GetObjectItemCaseSensitive(r, "id");
            if (!cJSON_GetObjectItemCaseSensitive(nr, "name")) {
                char auto_name[48];
                const char *rid = (id && cJSON_IsString(id)) ? id->valuestring : "rule";
                snprintf(auto_name, sizeof(auto_name), "规则 %s", rid);
                cJSON_AddStringToObject(nr, "name", auto_name);
            }
            if (!cJSON_GetObjectItemCaseSensitive(nr, "serviceType")) {
                cJSON_AddStringToObject(nr, "serviceType", "tcp");
            }
            cJSON_AddBoolToObject(nr, "enabled", false);
            cJSON_AddStringToObject(nr, "subdomain", "");
            const cJSON *svcj = cJSON_GetObjectItemCaseSensitive(nr, "serviceType");
            if (svcj && cJSON_IsString(svcj) && strcmp(svcj->valuestring, "https") == 0) {
                const cJSON *th = cJSON_GetObjectItemCaseSensitive(nr, "targetHost");
                cJSON_AddStringToObject(nr, "tlsName",
                                        (th && cJSON_IsString(th)) ? th->valuestring : "");
            }
            config_normalize_rule(nr, YB_BOARD_MAX_SESSIONS);
            cJSON_AddItemToArray(new_rules, nr);
            idx++;
        }
    }
    if (!new_rules) new_rules = cJSON_CreateArray();
    cJSON_ReplaceItemInObjectCaseSensitive(root, "rules", new_rules);

    cJSON *tun = cJSON_GetObjectItemCaseSensitive(root, "tunnel");
    cJSON *nt = cJSON_CreateObject();
    if (nt) {
        cJSON_AddBoolToObject(nt, "enabled", false);
        cJSON_AddStringToObject(nt, "host", YB_TUNNEL_SERVER_HOST);
        cJSON_AddNumberToObject(nt, "port", YB_TUNNEL_SERVER_PORT);
        cJSON_AddStringToObject(nt, "tlsServerName", YB_TUNNEL_SERVER_TLS_NAME);
        cJSON_AddStringToObject(nt, "deviceId", "");
        const cJSON *ms = tun ? cJSON_GetObjectItemCaseSensitive(tun, "maxSessions") : NULL;
        cJSON_AddNumberToObject(nt, "maxSessions",
                                (ms && cJSON_IsNumber(ms)) ? ms->valuedouble : YB_BOARD_MAX_SESSIONS);
        const cJSON *extra = tun ? cJSON_GetObjectItemCaseSensitive(tun, "extraTargetCidrs") : NULL;
        cJSON_AddItemToObject(nt, "extraTargetCidrs",
                              extra ? cJSON_Duplicate(extra, true) : cJSON_CreateArray());
        const cJSON *bp = tun ? cJSON_GetObjectItemCaseSensitive(tun, "boundProfileId") : NULL;
        const cJSON *bpre = tun ? cJSON_GetObjectItemCaseSensitive(tun, "boundPrefix") : NULL;
        const cJSON *br = tun ? cJSON_GetObjectItemCaseSensitive(tun, "bindReviewRequired") : NULL;
        cJSON_AddStringToObject(nt, "boundProfileId",
                                (bp && cJSON_IsString(bp)) ? bp->valuestring : "");
        cJSON_AddStringToObject(nt, "boundPrefix",
                                (bpre && cJSON_IsString(bpre)) ? bpre->valuestring : "");
        cJSON_AddBoolToObject(nt, "bindReviewRequired", cJSON_IsTrue(br));
        config_normalize_tunnel(nt);
        cJSON_ReplaceItemInObjectCaseSensitive(root, "tunnel", nt);
    }
}

static esp_err_t read_slot(nvs_handle_t h, int slot, cJSON **root_out, uint32_t *gen_out)
{
    uint8_t *blob = NULL;
    size_t blen = 0;
    esp_err_t err = read_blob_alloc(h, slot == 0 ? KEY_SLOT_A : KEY_SLOT_B, &blob, &blen);
    if (err != ESP_OK) return err;
    if (blen < REC_HDR_SIZE) {
        free(blob);
        return ESP_ERR_INVALID_SIZE;
    }
    rec_hdr_t hdr;
    memcpy(&hdr, blob, sizeof(hdr));
    if (hdr.magic != REC_MAGIC || hdr.len != blen - REC_HDR_SIZE) {
        free(blob);
        return ESP_ERR_INVALID_RESPONSE;
    }
    uint32_t crc = crc32_update(0, blob + REC_HDR_SIZE, hdr.len);
    if (crc != hdr.crc) {
        free(blob);
        return ESP_ERR_INVALID_CRC;
    }
    cJSON *root = cJSON_ParseWithLength((const char *)blob + REC_HDR_SIZE, hdr.len);
    free(blob);
    if (!root || !cJSON_IsObject(root)) {
        if (root) cJSON_Delete(root);
        return ESP_ERR_INVALID_RESPONSE;
    }
    /* Detect old schema version before running the v2 structure check. */
    const cJSON *sv = cJSON_GetObjectItemCaseSensitive(root, "schemaVersion");
    if (sv && cJSON_IsNumber(sv) && sv->valueint == 1) {
        migrate_snapshot_v1(root);
        /* Clear any legacy token: it may belong to another node and the
         * replacement credential is entered explicitly on the new endpoint. */
        cJSON *creds = read_creds_locked(h);
        if (creds) {
            bool ok = json_set_item(creds, "tunnelToken", cJSON_CreateString(""));
            cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPending");
            cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingClear");
            cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingActive");
            cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingRev");
            if (ok) write_creds_locked(h, creds);
            cJSON_Delete(creds);
        }
        ESP_LOGW(TAG, "migrated schema v1 snapshot to v2 (rules disabled, tunnel token cleared)");
    }
    if (!snapshot_structure_valid(root)) {
        cJSON_Delete(root);
        return ESP_ERR_INVALID_RESPONSE;
    }
    const cJSON *rev = cJSON_GetObjectItemCaseSensitive(root, "revision");
    if (!rev || (uint32_t)rev->valuedouble != hdr.gen) {
        cJSON_Delete(root);
        return ESP_ERR_INVALID_RESPONSE;
    }
    *root_out = root;
    *gen_out = hdr.gen;
    return ESP_OK;
}

static esp_err_t write_snapshot_blob(nvs_handle_t h, int slot, const cJSON *root, uint32_t gen)
{
    char *json = cJSON_PrintUnformatted(root);
    if (!json) return ESP_ERR_NO_MEM;
    size_t len = strlen(json);
    if (len == 0 || len > YB_CFG_MAX_SNAPSHOT_BYTES) {
        cJSON_free(json);
        return ESP_ERR_INVALID_SIZE;
    }
    size_t total = REC_HDR_SIZE + len;
    uint8_t *blob = malloc(total);
    if (!blob) {
        cJSON_free(json);
        return ESP_ERR_NO_MEM;
    }
    rec_hdr_t hdr = {
        .magic = REC_MAGIC,
        .gen = gen,
        .len = (uint32_t)len,
        .crc = crc32_update(0, (const uint8_t *)json, len),
    };
    memcpy(blob, &hdr, sizeof(hdr));
    memcpy(blob + REC_HDR_SIZE, json, len);
    cJSON_free(json);
    esp_err_t err = nvs_set_blob(h, slot == 0 ? KEY_SLOT_A : KEY_SLOT_B, blob, total);
    free(blob);
    if (err != ESP_OK) return err;
    err = nvs_commit(h);
    if (err != ESP_OK) return err;

    /* Read back and verify before moving the active pointer. */
    uint8_t *verify = NULL;
    size_t vlen = 0;
    err = read_blob_alloc(h, slot == 0 ? KEY_SLOT_A : KEY_SLOT_B, &verify, &vlen);
    if (err != ESP_OK) return err;
    bool ok = false;
    if (vlen >= REC_HDR_SIZE) {
        rec_hdr_t vh;
        memcpy(&vh, verify, sizeof(vh));
        ok = (vh.magic == REC_MAGIC && vh.gen == gen && vh.len == vlen - REC_HDR_SIZE &&
              vh.crc == crc32_update(0, verify + REC_HDR_SIZE, vh.len));
    }
    free(verify);
    return ok ? ESP_OK : ESP_ERR_INVALID_CRC;
}

static esp_err_t write_active_ptr(nvs_handle_t h, int slot, uint32_t gen)
{
    active_ptr_t ptr = { .slot = (uint8_t)slot, .gen = gen };
    esp_err_t err = nvs_set_blob(h, KEY_ACTIVE, &ptr, sizeof(ptr));
    if (err != ESP_OK) return err;
    return nvs_commit(h);
}

/* ------------------------------------------------------------------------- */
/* Init / load                                                               */
/* ------------------------------------------------------------------------- */

static void reconcile_staged_token_locked(nvs_handle_t h, uint32_t loaded_rev)
{
    cJSON *creds = read_creds_locked(h);
    if (!creds) return;
    cJSON *active = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPendingActive");
    if (!active || !cJSON_IsTrue(active)) {
        cJSON_Delete(creds);
        return;
    }
    cJSON *rev_j = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPendingRev");
    bool has_rev = rev_j && cJSON_IsNumber(rev_j) && rev_j->valuedouble >= 1;
    bool match = has_rev && ((uint32_t)rev_j->valuedouble == loaded_rev);
    bool ok = true;
    if (match) {
        cJSON *clear = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPendingClear");
        cJSON *pending = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPending");
        if (clear && cJSON_IsTrue(clear)) {
            ok = json_set_item(creds, "tunnelToken", cJSON_CreateString(""));
        } else if (pending && cJSON_IsString(pending)) {
            ok = json_set_item(creds, "tunnelToken", cJSON_CreateString(pending->valuestring));
        } else {
            ok = false;
        }
    }
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPending");
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingClear");
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingActive");
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingRev");
    if (ok) {
        esp_err_t werr = write_creds_locked(h, creds);
        if (werr != ESP_OK) {
            ESP_LOGE(TAG, "reconcile staged token write failed: %s", esp_err_to_name(werr));
        } else if (match) {
            ESP_LOGI(TAG, "reconciled staged tunnel token for rev %u", (unsigned)loaded_rev);
        } else {
            ESP_LOGW(TAG, "discarded stale staged tunnel token (loaded rev %u)", (unsigned)loaded_rev);
        }
    } else {
        ESP_LOGE(TAG, "staged tunnel token record corrupt for rev %u", (unsigned)loaded_rev);
    }
    cJSON_Delete(creds);
}

static void load_initial(void)
{
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "open yb_main failed: %s", esp_err_to_name(err));
        s_root = config_store_default_snapshot();
        s_revision = 0;
        s_recovery = true;
        return;
    }

    uint8_t *slots_present_check = NULL;
    size_t check_len = 0;
    bool any_slot = (nvs_get_blob(h, KEY_SLOT_A, NULL, &check_len) == ESP_OK) ||
                    (nvs_get_blob(h, KEY_SLOT_B, NULL, &check_len) == ESP_OK);
    uint8_t *active_raw = NULL;
    size_t active_len = 0;
    esp_err_t active_err = read_blob_alloc(h, KEY_ACTIVE, &active_raw, &active_len);
    bool active_ok = false;
    int active_slot = -1;
    uint32_t active_gen = 0;
    if (active_err == ESP_OK && active_len == sizeof(active_ptr_t)) {
        active_ptr_t ptr;
        memcpy(&ptr, active_raw, sizeof(ptr));
        if (ptr.slot <= 1 && ptr.gen >= 1) {
            active_slot = ptr.slot;
            active_gen = ptr.gen;
            active_ok = true;
        }
    }
    free(active_raw);

    if (!any_slot && active_err != ESP_OK) {
        /* Fresh device: write defaults as generation 1 in slot A. */
        cJSON *def = config_store_default_snapshot();
        if (def) {
            cJSON_ReplaceItemInObject(def, "revision", cJSON_CreateNumber(1));
            esp_err_t werr = write_snapshot_blob(h, 0, def, 1);
            if (werr == ESP_OK) {
                werr = write_active_ptr(h, 0, 1);
            }
            if (werr == ESP_OK) {
                s_root = def;
                s_revision = 1;
                s_active_slot = 0;
                s_active_gen = 1;
                s_recovery = false;
                ESP_LOGI(TAG, "initialized default configuration (rev 1)");
            } else {
                ESP_LOGE(TAG, "failed to initialize default config: %s", esp_err_to_name(werr));
                cJSON_Delete(def);
                s_root = config_store_default_snapshot();
                s_recovery = true;
            }
        } else {
            s_root = NULL;
            s_recovery = true;
        }
        nvs_close(h);
        if (!s_root) {
            s_root = config_store_default_snapshot();
            s_revision = 0;
            s_recovery = true;
        }
        return;
    }

    cJSON *root = NULL;
    uint32_t gen = 0;
    if (active_ok) {
        err = read_slot(h, active_slot, &root, &gen);
        if (err == ESP_OK && gen == active_gen) {
            s_root = root;
            s_revision = gen;
            s_active_slot = active_slot;
            s_active_gen = gen;
            s_recovery = false;
            reconcile_staged_token_locked(h, gen);
            ESP_LOGI(TAG, "loaded config slot %c rev %u", active_slot ? 'B' : 'A', (unsigned)gen);
            nvs_close(h);
            return;
        }
        ESP_LOGE(TAG, "active config record invalid: %s", esp_err_to_name(err));
        if (root) cJSON_Delete(root);
    } else {
        ESP_LOGE(TAG, "active pointer missing/corrupt (err %s)", esp_err_to_name(active_err));
    }
    /* Do not silently resurrect old config: serve defaults in recovery mode. */
    nvs_close(h);
    s_root = config_store_default_snapshot();
    s_revision = 0;
    s_recovery = true;
    if (s_root) {
        const cJSON *tun = cJSON_GetObjectItemCaseSensitive(s_root, "tunnel");
        if (tun) {
            cJSON_ReplaceItemInObject(tun, "enabled", cJSON_CreateBool(false));
        }
    }
    ESP_LOGE(TAG, "entered local configuration recovery mode (tunnel/tasks disabled)");
}

esp_err_t config_store_init(void)
{
    if (s_lock) return ESP_OK;
    s_lock = xSemaphoreCreateRecursiveMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;

    esp_err_t err = nvs_flash_init_partition(YB_CFG_NVS_PARTITION);
    if (err != ESP_OK) {
        /* Never auto-erase: report diagnostic and enter recovery mode. */
        ESP_LOGE(TAG, "nvs_flash_init_partition(%s) failed: %s (not erasing)",
                 YB_CFG_NVS_PARTITION, esp_err_to_name(err));
        s_partition_ready = false;
        s_recovery = true;
        s_root = config_store_default_snapshot();
        s_revision = 0;
        return ESP_OK;
    }
    s_partition_ready = true;
    load_initial();
    if (!s_root) {
        s_root = config_store_default_snapshot();
        s_revision = 0;
        s_recovery = true;
    }
    return ESP_OK;
}

bool config_store_is_recovery(void)
{
    return s_recovery;
}

uint32_t config_store_revision(void)
{
    return s_revision;
}

cJSON *config_store_get_snapshot(void)
{
    if (!s_lock) return NULL;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    cJSON *copy = s_root ? cJSON_Duplicate(s_root, true) : NULL;
    xSemaphoreGiveRecursive(s_lock);
    return copy;
}

char *config_store_serialize(const cJSON *root)
{
    if (!root) return NULL;
    return cJSON_PrintUnformatted(root);
}

static esp_err_t stage_tunnel_token_locked(nvs_handle_t h, const char *token, uint32_t target_rev)
{
    cJSON *creds = read_creds_locked(h);
    if (!creds) return ESP_ERR_NO_MEM;
    bool clear = (!token || token[0] == '\0');
    bool ok = json_set_item(creds, "tunnelTokenPending", cJSON_CreateString(clear ? "" : token)) &&
              json_set_item(creds, "tunnelTokenPendingClear", cJSON_CreateBool(clear)) &&
              json_set_item(creds, "tunnelTokenPendingActive", cJSON_CreateBool(true));
    if (ok && target_rev > 0) {
        ok = json_set_item(creds, "tunnelTokenPendingRev", cJSON_CreateNumber(target_rev));
    } else if (ok) {
        cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingRev");
    }
    esp_err_t err = ok ? write_creds_locked(h, creds) : ESP_ERR_NO_MEM;
    cJSON_Delete(creds);
    return err;
}

static esp_err_t activate_staged_token_locked(nvs_handle_t h, bool require_present)
{
    cJSON *creds = read_creds_locked(h);
    if (!creds) return ESP_ERR_NO_MEM;
    cJSON *active = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPendingActive");
    if (!active || !cJSON_IsTrue(active)) {
        cJSON_Delete(creds);
        return require_present ? ESP_ERR_INVALID_STATE : ESP_OK;
    }
    cJSON *clear = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPendingClear");
    cJSON *pending = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPending");
    const char *val = NULL;
    if (clear && cJSON_IsTrue(clear)) {
        val = "";
    } else if (pending && cJSON_IsString(pending)) {
        val = pending->valuestring;
    } else {
        cJSON_Delete(creds);
        return ESP_ERR_INVALID_STATE;
    }
    if (!json_set_item(creds, "tunnelToken", cJSON_CreateString(val))) {
        cJSON_Delete(creds);
        return ESP_ERR_NO_MEM;
    }
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPending");
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingClear");
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingActive");
    cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingRev");
    esp_err_t err = write_creds_locked(h, creds);
    cJSON_Delete(creds);
    return err;
}

static void discard_staged_token_locked(nvs_handle_t h)
{
    cJSON *creds = read_creds_locked(h);
    if (!creds) return;
    cJSON *active = cJSON_GetObjectItemCaseSensitive(creds, "tunnelTokenPendingActive");
    if (active && cJSON_IsTrue(active)) {
        cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPending");
        cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingClear");
        cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingActive");
        cJSON_DeleteItemFromObjectCaseSensitive(creds, "tunnelTokenPendingRev");
        write_creds_locked(h, creds);
    }
    cJSON_Delete(creds);
}

esp_err_t config_store_commit_with_token(const cJSON *candidate, uint32_t expected_rev,
                                         const char *scope,
                                         bool update_token, const char *token,
                                         uint32_t *new_rev,
                                         char *err_code, size_t code_sz,
                                         char *err_field, size_t field_sz,
                                         char *err_msg, size_t msg_sz)
{
    if (err_code && code_sz) err_code[0] = '\0';
    if (err_field && field_sz) err_field[0] = '\0';
    if (err_msg && msg_sz) err_msg[0] = '\0';
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    if (!candidate || !cJSON_IsObject(candidate)) return ESP_ERR_INVALID_ARG;

    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    if (expected_rev != s_revision) {
        if (err_code && code_sz) strlcpy(err_code, "VERSION_CONFLICT", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "配置已被其他操作修改，请重新加载", msg_sz);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_INVALID_VERSION;
    }
    if (s_revision >= 0xFFFFFFFEu) {
        if (err_code && code_sz) strlcpy(err_code, "REVISION_EXHAUSTED", code_sz);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }

    cJSON *copy = cJSON_Duplicate(candidate, true);
    if (!copy) {
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    uint32_t rev = s_revision + 1;
    if (!json_set_item(copy, "schemaVersion", cJSON_CreateNumber(YB_CFG_SCHEMA_VERSION)) ||
        !json_set_item(copy, "revision", cJSON_CreateNumber(rev))) {
        cJSON_Delete(copy);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }

    char *json = cJSON_PrintUnformatted(copy);
    if (!json) {
        cJSON_Delete(copy);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    size_t len = strlen(json);
    if (len > YB_CFG_MAX_SNAPSHOT_BYTES) {
        if (err_code && code_sz) strlcpy(err_code, "CONFIG_TOO_LARGE", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "配置超过 64 KiB 上限", msg_sz);
        cJSON_free(json);
        cJSON_Delete(copy);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_INVALID_SIZE;
    }
    cJSON_free(json);

    char vcode[40] = {0}, vfield[48] = {0}, vmsg[160] = {0};
    bool valid = snapshot_structure_valid(copy) &&
                 config_validate_snapshot(copy, vcode, sizeof(vcode), vfield, sizeof(vfield),
                                          vmsg, sizeof(vmsg));
    if (!valid) {
        if (err_code && code_sz) {
            strlcpy(err_code, vcode[0] ? vcode : "INVALID_CONFIG", code_sz);
        }
        if (err_field && field_sz) strlcpy(err_field, vfield, field_sz);
        if (err_msg && msg_sz) {
            strlcpy(err_msg, vmsg[0] ? vmsg : "配置结构无效或超出板卡上限", msg_sz);
        }
        cJSON_Delete(copy);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err != ESP_OK) {
        if (err_code && code_sz) strlcpy(err_code, "CONFIG_STORAGE_UNAVAILABLE", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "配置存储不可用", msg_sz);
        cJSON_Delete(copy);
        xSemaphoreGiveRecursive(s_lock);
        return err;
    }

    if (update_token) {
        err = stage_tunnel_token_locked(h, token, rev);
        if (err != ESP_OK) {
            nvs_close(h);
            if (err_code && code_sz) strlcpy(err_code, "TOKEN_STORE_FAILED", code_sz);
            if (err_field && field_sz) strlcpy(err_field, "deviceToken", field_sz);
            if (err_msg && msg_sz) strlcpy(err_msg, "令牌暂存失败", msg_sz);
            cJSON_Delete(copy);
            xSemaphoreGiveRecursive(s_lock);
            return err;
        }
    }

    bool have_active = (s_active_slot == 0 || s_active_slot == 1);
    int prev_slot = s_active_slot;
    uint32_t prev_gen = s_active_gen;
    int target_slot = have_active ? 1 - s_active_slot : 0;
    err = write_snapshot_blob(h, target_slot, copy, rev);
    if (err == ESP_OK) {
        err = write_active_ptr(h, target_slot, rev);
    }
    if (err != ESP_OK) {
        if (update_token) discard_staged_token_locked(h);
        nvs_close(h);
        if (err_code && code_sz) strlcpy(err_code, "CONFIG_WRITE_FAILED", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "配置写入或校验失败", msg_sz);
        cJSON_Delete(copy);
        xSemaphoreGiveRecursive(s_lock);
        return err;
    }

    if (update_token) {
        err = activate_staged_token_locked(h, true);
        if (err != ESP_OK) {
            if (have_active && prev_slot >= 0) {
                esp_err_t rb = write_active_ptr(h, prev_slot, prev_gen);
                if (rb != ESP_OK) {
                    ESP_LOGE(TAG, "rollback active ptr failed after token error: %s", esp_err_to_name(rb));
                }
            }
            discard_staged_token_locked(h);
            nvs_close(h);
            if (err_code && code_sz) strlcpy(err_code, "TOKEN_STORE_FAILED", code_sz);
            if (err_field && field_sz) strlcpy(err_field, "deviceToken", field_sz);
            if (err_msg && msg_sz) strlcpy(err_msg, "令牌生效失败，已保留原配置", msg_sz);
            cJSON_Delete(copy);
            xSemaphoreGiveRecursive(s_lock);
            return err;
        }
    }
    nvs_close(h);

    if (s_root) cJSON_Delete(s_root);
    s_root = copy;
    s_revision = rev;
    s_active_slot = target_slot;
    s_active_gen = rev;
    s_recovery = false;
    if (new_rev) *new_rev = rev;
    xSemaphoreGiveRecursive(s_lock);

    yb_config_changed_t ev = { .revision = rev };
    strlcpy(ev.scope, scope ? scope : "all", sizeof(ev.scope));
    esp_event_post(YB_EVENT, YB_EVENT_CONFIG_CHANGED, &ev, sizeof(ev), 0);
    ESP_LOGI(TAG, "config committed rev=%u scope=%s slot=%c",
             (unsigned)rev, ev.scope, target_slot ? 'B' : 'A');
    return ESP_OK;
}

esp_err_t config_store_commit(const cJSON *candidate, uint32_t expected_rev,
                              const char *scope, uint32_t *new_rev,
                              char *err_code, size_t code_sz,
                              char *err_field, size_t field_sz,
                              char *err_msg, size_t msg_sz)
{
    return config_store_commit_with_token(candidate, expected_rev, scope,
                                          false, NULL, new_rev,
                                          err_code, code_sz, err_field, field_sz,
                                          err_msg, msg_sz);
}

esp_err_t config_store_get_tunnel_state(cJSON **snap_out, char token_out[44], bool *token_set)
{
    if (snap_out) *snap_out = NULL;
    if (token_out) token_out[0] = '\0';
    if (token_set) *token_set = false;
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    if (snap_out) {
        *snap_out = s_root ? cJSON_Duplicate(s_root, true) : NULL;
        if (!*snap_out) {
            xSemaphoreGiveRecursive(s_lock);
            return ESP_ERR_NO_MEM;
        }
    }
    nvs_handle_t h;
    if (open_main(NVS_READONLY, &h) == ESP_OK) {
        cJSON *creds = read_creds_locked(h);
        nvs_close(h);
        if (creds) {
            cJSON *tok = cJSON_GetObjectItemCaseSensitive(creds, "tunnelToken");
            if (tok && cJSON_IsString(tok) && tok->valuestring[0] != '\0') {
                if (token_out) strlcpy(token_out, tok->valuestring, 44);
                if (token_set) *token_set = true;
            }
            cJSON_Delete(creds);
        }
    }
    xSemaphoreGiveRecursive(s_lock);
    return ESP_OK;
}

/* ------------------------------------------------------------------------- */
/* Credentials                                                               */
/* ------------------------------------------------------------------------- */

static cJSON *read_creds_locked(nvs_handle_t h)
{
    char buf[1024];
    size_t len = sizeof(buf);
    if (nvs_get_str(h, KEY_CREDS, buf, &len) != ESP_OK) {
        return cJSON_Parse("{\"wifi\":{\"ssid\":\"\",\"security\":\"open\","
                           "\"password\":\"\",\"hidden\":false},\"tunnelToken\":\"\"}");
    }
    cJSON *o = cJSON_Parse(buf);
    if (!o || !cJSON_IsObject(o)) {
        if (o) cJSON_Delete(o);
        return cJSON_Parse("{\"wifi\":{\"ssid\":\"\",\"security\":\"open\","
                           "\"password\":\"\",\"hidden\":false},\"tunnelToken\":\"\"}");
    }
    return o;
}

static esp_err_t write_creds_locked(nvs_handle_t h, cJSON *creds)
{
    char *s = cJSON_PrintUnformatted(creds);
    if (!s) return ESP_ERR_NO_MEM;
    esp_err_t err = nvs_set_str(h, KEY_CREDS, s);
    if (err == ESP_OK) err = nvs_commit(h);
    cJSON_free(s);
    return err;
}

cJSON *config_store_get_credentials(void)
{
    if (!s_lock) return NULL;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    cJSON *out = NULL;
    if (open_main(NVS_READONLY, &h) == ESP_OK) {
        out = read_creds_locked(h);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return out;
}

esp_err_t config_store_wifi_get(char *ssid, size_t ssid_sz, char *security, size_t sec_sz,
                                char *password, size_t pass_sz, bool *hidden)
{
    cJSON *creds = config_store_get_credentials();
    if (!creds) return ESP_ERR_NO_MEM;
    cJSON *wifi = cJSON_GetObjectItemCaseSensitive(creds, "wifi");
    esp_err_t err = ESP_ERR_NOT_FOUND;
    if (wifi && cJSON_IsObject(wifi)) {
        const cJSON *j_ssid = cJSON_GetObjectItemCaseSensitive(wifi, "ssid");
        const cJSON *j_sec = cJSON_GetObjectItemCaseSensitive(wifi, "security");
        const cJSON *j_pass = cJSON_GetObjectItemCaseSensitive(wifi, "password");
        const cJSON *j_hid = cJSON_GetObjectItemCaseSensitive(wifi, "hidden");
        if (j_ssid && cJSON_IsString(j_ssid) && j_ssid->valuestring[0] != '\0') {
            strlcpy(ssid, j_ssid->valuestring, ssid_sz);
            strlcpy(security, (j_sec && cJSON_IsString(j_sec)) ? j_sec->valuestring : "open", sec_sz);
            strlcpy(password, (j_pass && cJSON_IsString(j_pass)) ? j_pass->valuestring : "", pass_sz);
            if (hidden) *hidden = j_hid && cJSON_IsTrue(j_hid);
            err = ESP_OK;
        }
    }
    cJSON_Delete(creds);
    return err;
}

bool config_store_wifi_has_saved(void)
{
    char ssid[33] = {0};
    char sec[8];
    char pass[65];
    bool hidden;
    return config_store_wifi_get(ssid, sizeof(ssid), sec, sizeof(sec),
                                 pass, sizeof(pass), &hidden) == ESP_OK;
}

esp_err_t config_store_wifi_set(const char *ssid, const char *security,
                                const char *password, bool hidden)
{
    if (!ssid || !security || !password) return ESP_ERR_INVALID_ARG;
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err != ESP_OK) {
        xSemaphoreGiveRecursive(s_lock);
        return err;
    }
    cJSON *creds = read_creds_locked(h);
    if (!creds) {
        nvs_close(h);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    cJSON *wifi = cJSON_CreateObject();
    if (!wifi) {
        cJSON_Delete(creds);
        nvs_close(h);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddStringToObject(wifi, "ssid", ssid);
    cJSON_AddStringToObject(wifi, "security", security);
    cJSON_AddStringToObject(wifi, "password", password);
    cJSON_AddBoolToObject(wifi, "hidden", hidden);
    if (!json_set_item(creds, "wifi", wifi)) {
        cJSON_Delete(creds);
        nvs_close(h);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    err = write_creds_locked(h, creds);
    cJSON_Delete(creds);
    nvs_close(h);
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

esp_err_t config_store_set_tunnel_token(const char *token)
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err != ESP_OK) {
        xSemaphoreGiveRecursive(s_lock);
        return err;
    }
    cJSON *creds = read_creds_locked(h);
    if (!creds) {
        nvs_close(h);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    if (!json_set_item(creds, "tunnelToken", cJSON_CreateString(token ? token : ""))) {
        cJSON_Delete(creds);
        nvs_close(h);
        xSemaphoreGiveRecursive(s_lock);
        return ESP_ERR_NO_MEM;
    }
    err = write_creds_locked(h, creds);
    cJSON_Delete(creds);
    nvs_close(h);
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

bool config_store_get_tunnel_token(char out[44])
{
    if (out) out[0] = '\0';
    cJSON *creds = config_store_get_credentials();
    if (!creds) return false;
    bool ok = false;
    cJSON *tok = cJSON_GetObjectItemCaseSensitive(creds, "tunnelToken");
    if (tok && cJSON_IsString(tok) && tok->valuestring[0] != '\0') {
        if (out) strlcpy(out, tok->valuestring, 44);
        ok = true;
    }
    cJSON_Delete(creds);
    return ok;
}

static bool valid_tunnel_id_str(const char *s)
{
    if (!s || strlen(s) != 16) return false;
    for (int i = 0; i < 16; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'))) return false;
    }
    return true;
}

/* Encode 10 random bytes (80 bits) as 16 lowercase RFC 4648 Base32 chars,
 * MSB first, without padding. */
static void encode_tunnel_id_10(const uint8_t in[10], char out[17])
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint32_t acc = 0;
    int bits = 0;
    int oi = 0;
    for (int i = 0; i < 10; i++) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[oi++] = alphabet[(acc >> bits) & 0x1f];
        }
    }
    out[oi] = '\0';
}

static esp_err_t read_tunnel_id_from_nvs(char out[17], bool *found)
{
    *found = false;
    nvs_handle_t h;
    esp_err_t err = nvs_open_from_partition("nvs", NS_FACTORY, NVS_READONLY, &h);
    if (err == ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (err != ESP_OK) return err;
    char buf[17] = {0};
    size_t len = sizeof(buf);
    err = nvs_get_str(h, KEY_TUNNEL_ID, buf, &len);
    nvs_close(h);
    if (err == ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (err != ESP_OK) return err;
    if (len != 17 || !valid_tunnel_id_str(buf)) return ESP_ERR_INVALID_STATE;
    memcpy(out, buf, 17);
    *found = true;
    return ESP_OK;
}

esp_err_t config_store_tunnel_id(char out[17])
{
    if (out) out[0] = '\0';
    if (s_lock) xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    char buf[17] = {0};
    bool found = false;
    esp_err_t err = read_tunnel_id_from_nvs(buf, &found);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "read tunnel_id failed: %s", esp_err_to_name(err));
        if (s_lock) xSemaphoreGiveRecursive(s_lock);
        return err;
    }
    if (!found) {
        uint8_t rnd[10];
        esp_fill_random(rnd, sizeof(rnd));
        encode_tunnel_id_10(rnd, buf);
        if (!valid_tunnel_id_str(buf)) {
            if (s_lock) xSemaphoreGiveRecursive(s_lock);
            return ESP_ERR_INVALID_STATE;
        }
        nvs_handle_t h;
        err = nvs_open_from_partition("nvs", NS_FACTORY, NVS_READWRITE, &h);
        if (err != ESP_OK) {
            if (s_lock) xSemaphoreGiveRecursive(s_lock);
            return err;
        }
        err = nvs_set_str(h, KEY_TUNNEL_ID, buf);
        if (err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
        if (err != ESP_OK) {
            if (s_lock) xSemaphoreGiveRecursive(s_lock);
            return err;
        }
        char verify[17] = {0};
        bool vfound = false;
        err = read_tunnel_id_from_nvs(verify, &vfound);
        if (err != ESP_OK || !vfound || strcmp(verify, buf) != 0) {
            err = err != ESP_OK ? err : ESP_ERR_INVALID_STATE;
            if (s_lock) xSemaphoreGiveRecursive(s_lock);
            return err;
        }
    }
    if (out) memcpy(out, buf, 17);
    if (s_lock) xSemaphoreGiveRecursive(s_lock);
    return ESP_OK;
}

esp_err_t config_store_stage_tunnel_token(const char *token)
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = stage_tunnel_token_locked(h, token, 0);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

esp_err_t config_store_activate_staged_token(void)
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = activate_staged_token_locked(h, true);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

void config_store_discard_staged_token(void)
{
    if (!s_lock) return;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    if (open_main(NVS_READWRITE, &h) == ESP_OK) {
        discard_staged_token_locked(h);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
}

/* ------------------------------------------------------------------------- */
/* Legacy migration / factory reset                                          */
/* ------------------------------------------------------------------------- */

bool config_store_legacy_wifi_read(char *ssid, size_t ssid_sz, char *pass, size_t pass_sz, bool *hidden)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("nvs", NS_LEGACY, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t len = ssid_sz;
    bool ok = (nvs_get_str(h, "wifi_ssid", ssid, &len) == ESP_OK && ssid[0] != '\0');
    if (ok) {
        len = pass_sz;
        if (nvs_get_str(h, "wifi_pass", pass, &len) != ESP_OK) {
            pass[0] = '\0';
        }
        if (hidden) *hidden = false;
    }
    nvs_close(h);
    return ok;
}

void config_store_legacy_wifi_clear(void)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("nvs", NS_LEGACY, NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_key(h, "wifi_ssid");
        nvs_erase_key(h, "wifi_pass");
        nvs_commit(h);
        nvs_close(h);
    }
    config_store_set_migration_done();
}

bool config_store_migration_done(void)
{
    if (!s_lock) return false;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    uint8_t v = 0;
    bool done = false;
    if (open_main(NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_u8(h, KEY_MIGRATED, &v) == ESP_OK && v == 1) done = true;
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return done;
}

void config_store_set_migration_done(void)
{
    if (!s_lock) return;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    if (open_main(NVS_READWRITE, &h) == ESP_OK) {
        uint8_t v = 1;
        if (nvs_set_u8(h, KEY_MIGRATED, v) == ESP_OK) nvs_commit(h);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
}

/* ------------------------------------------------------------------------- */
/* Misc namespaced records                                                   */
/* ------------------------------------------------------------------------- */

static void task_marker_key(const char *task_id, char key[16])
{
    uint32_t h = 2166136261u;
    for (const char *p = task_id; *p; p++) {
        h ^= (unsigned char)*p;
        h *= 16777619u;
    }
    snprintf(key, 16, "tm_%08lx", (unsigned long)h);
}

esp_err_t config_store_task_marker_get(const char *task_id, char *out, size_t out_sz)
{
    if (!task_id || !out || out_sz == 0 || !s_lock) return ESP_ERR_INVALID_ARG;
    out[0] = '\0';
    char key[16];
    task_marker_key(task_id, key);
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READONLY, &h);
    if (err == ESP_OK) {
        size_t len = out_sz;
        err = nvs_get_str(h, key, out, &len);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

esp_err_t config_store_task_marker_set(const char *task_id, const char *value)
{
    if (!task_id || !value || !s_lock) return ESP_ERR_INVALID_ARG;
    char key[16];
    task_marker_key(task_id, key);
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_str(h, key, value);
        if (err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

esp_err_t config_store_ota_record_get(char **json_out)
{
    if (!json_out || !s_lock) return ESP_ERR_INVALID_ARG;
    *json_out = NULL;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READONLY, &h);
    if (err == ESP_OK) {
        size_t len = 0;
        err = nvs_get_str(h, KEY_OTA_REC, NULL, &len);
        if (err == ESP_OK && len > 0 && len < 4096) {
            char *buf = malloc(len);
            if (!buf) {
                err = ESP_ERR_NO_MEM;
            } else {
                size_t got = len;
                err = nvs_get_str(h, KEY_OTA_REC, buf, &got);
                if (err == ESP_OK) *json_out = buf; else free(buf);
            }
        }
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

esp_err_t config_store_ota_record_set(const char *json)
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    nvs_handle_t h;
    esp_err_t err = open_main(NVS_READWRITE, &h);
    if (err == ESP_OK) {
        if (json) {
            err = nvs_set_str(h, KEY_OTA_REC, json);
        } else {
            err = nvs_erase_key(h, KEY_OTA_REC);
        }
        if (err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
    }
    xSemaphoreGiveRecursive(s_lock);
    return err;
}

esp_err_t config_store_factory_reset(void)
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    config_store_legacy_wifi_clear();
    esp_err_t err = nvs_flash_erase_partition(YB_CFG_NVS_PARTITION);
    if (err == ESP_OK) {
        err = nvs_flash_init_partition(YB_CFG_NVS_PARTITION);
    }
    if (err == ESP_OK) {
        s_partition_ready = true;
        s_active_slot = -1;
        s_active_gen = 0;
        s_recovery = false;
        nvs_handle_t h;
        if (open_main(NVS_READWRITE, &h) == ESP_OK) {
            cJSON *def = config_store_default_snapshot();
            if (def) {
                cJSON_ReplaceItemInObjectCaseSensitive(def, "revision", cJSON_CreateNumber(1));
                err = write_snapshot_blob(h, 0, def, 1);
                if (err == ESP_OK) {
                    err = write_active_ptr(h, 0, 1);
                    s_root = def;
                    s_revision = 1;
                    s_active_slot = 0;
                    s_active_gen = 1;
                } else {
                    cJSON_Delete(def);
                }
            }
            nvs_close(h);
        } else {
            err = ESP_FAIL;
        }
    }
    xSemaphoreGiveRecursive(s_lock);
    return err;
}
