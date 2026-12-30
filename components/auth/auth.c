#include "auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "nvs.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/md.h"

#include "board_config.h"
#include "config_store.h"

static const char *TAG = "auth";

#define NS_FACTORY      "yb_factory"
#define NS_AUTH         "yb_auth"
#define KEY_ACCT        "acct"
#define KEY_ADM_VER     "adm_ver"
#define KEY_ADM_ITER    "adm_iter"
#define KEY_ADM_SALT    "adm_salt"
#define KEY_ADM_HASH    "adm_hash"

/* PBKDF2-HMAC-SHA256 work factor for the embedded admin account.
 * 600000 iterations (OWASP server baseline) takes ~35 s on ESP32-S3 per
 * verification; 10000 keeps the standard PBKDF2 KDF while keeping login
 * responsive (~0.6 s). Older records keep their stored count and are
 * re-hashed lazily on the next successful login / password change. */
#define PBKDF2_ITER_DEFAULT 10000u
#define PBKDF2_SALT_LEN     16u
#define PBKDF2_HASH_LEN     32u

#define MAX_SESSIONS        2
#define SESSION_IDLE_MS     (30 * 60 * 1000LL)
#define SESSION_ABS_MS      (12 * 60 * 60 * 1000LL)

#define MAX_CONFIRMS        YB_BOARD_MAX_CONFIRMS
#define CONFIRM_TTL_MS      60000LL

#define MAX_SRC_TRACK       8
#define SRC_WINDOW_MS       (5 * 60 * 1000LL)
#define SRC_MAX_FAILS       5
#define SRC_COOLDOWN_MS     (5 * 60 * 1000LL)
#define GLOBAL_WINDOW_MS    60000LL
#define GLOBAL_MAX_FAILS    10

typedef struct {
    bool valid;
    bool present;
    uint32_t version;
    uint32_t iterations;
    char salt_hex[33];
    char hash_hex[65];
    bool is_default;
} auth_record_t;

typedef struct {
    bool valid;
    char id[65];
    char csrf[65];
    bool default_pw;
    int64_t created_ms;
    int64_t last_ms;
} session_t;

typedef struct {
    bool used;
    char token[65];
    char session_id[65];
    char action[24];
    uint32_t revision;
    int64_t expires_ms;
} confirm_t;

typedef struct {
    bool used;
    char ip[40];
    int64_t window_start_ms;
    int fails;
    int64_t blocked_until_ms;
} src_track_t;

static auth_record_t s_baseline;
static auth_record_t s_account;
static bool s_account_corrupt;
static bool s_initialized;

static session_t s_sessions[MAX_SESSIONS] EXT_RAM_BSS_ATTR;
static confirm_t s_confirms[MAX_CONFIRMS] EXT_RAM_BSS_ATTR;
static src_track_t s_src_tracks[MAX_SRC_TRACK] EXT_RAM_BSS_ATTR;
static int64_t s_global_fails[GLOBAL_MAX_FAILS];
static int s_global_count;

static SemaphoreHandle_t s_state_lock;

/* Single-concurrency low-priority PBKDF2 worker */
typedef struct {
    char password[65];
    uint8_t salt[PBKDF2_SALT_LEN];
    size_t salt_len;
    uint32_t iterations;
    uint8_t out[PBKDF2_HASH_LEN];
    SemaphoreHandle_t done;
    int rc;
} pbkdf2_req_t;

#define PBKDF2_Q 4
static pbkdf2_req_t *s_pbkdf2_q[PBKDF2_Q];
static int s_pbkdf2_head, s_pbkdf2_tail, s_pbkdf2_count;
static SemaphoreHandle_t s_pbkdf2_lock;
static SemaphoreHandle_t s_pbkdf2_wake;
static TaskHandle_t s_pbkdf2_task;

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static bool ct_equal(const void *a, const void *b, size_t n)
{
    const volatile uint8_t *pa = a;
    const volatile uint8_t *pb = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_decode(const char *in, uint8_t *out, size_t out_len)
{
    if (!in || strlen(in) != out_len * 2) return false;
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(in[i * 2]);
        int lo = hex_nibble(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void random_hex(char *out, size_t bytes_len)
{
    uint8_t buf[32];
    if (bytes_len > sizeof(buf)) bytes_len = sizeof(buf);
    esp_fill_random(buf, bytes_len);
    hex_encode(buf, bytes_len, out);
}

static bool utf8_valid(const uint8_t *s, size_t len)
{
    size_t i = 0;
    while (i < len) {
        uint8_t c = s[i++];
        if (c < 0x80) continue;
        int extra;
        uint32_t cp;
        if ((c & 0xE0) == 0xC0) { if (c < 0xC2) return false; extra = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { extra = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { if (c > 0xF4) return false; extra = 3; cp = c & 0x07; }
        else return false;
        if (i + (size_t)extra > len) return false;
        for (int k = 0; k < extra; k++) {
            uint8_t cc = s[i++];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
            (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* PBKDF2 worker                                                             */
/* ------------------------------------------------------------------------- */

static void pbkdf2_worker_task(void *arg)
{
    (void)arg;
    for (;;) {
        xSemaphoreTake(s_pbkdf2_wake, portMAX_DELAY);
        for (;;) {
            xSemaphoreTake(s_pbkdf2_lock, portMAX_DELAY);
            pbkdf2_req_t *req = NULL;
            if (s_pbkdf2_count > 0) {
                req = s_pbkdf2_q[s_pbkdf2_head];
                s_pbkdf2_head = (s_pbkdf2_head + 1) % PBKDF2_Q;
                s_pbkdf2_count--;
            }
            xSemaphoreGive(s_pbkdf2_lock);
            if (!req) break;
            int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
                MBEDTLS_MD_SHA256, (const unsigned char *)req->password,
                strlen(req->password), req->salt, req->salt_len,
                req->iterations, PBKDF2_HASH_LEN, req->out);
            req->rc = rc;
            xSemaphoreGive(req->done);
        }
    }
}

static int hash_password(const char *password, const uint8_t *salt, size_t salt_len,
                         uint32_t iterations, uint8_t out[PBKDF2_HASH_LEN])
{
    pbkdf2_req_t *req = calloc(1, sizeof(*req));
    if (!req) return -1;
    strlcpy(req->password, password, sizeof(req->password));
    memcpy(req->salt, salt, salt_len);
    req->salt_len = salt_len;
    req->iterations = iterations;
    req->done = xSemaphoreCreateBinary();
    if (!req->done) {
        free(req);
        return -1;
    }
    xSemaphoreTake(s_pbkdf2_lock, portMAX_DELAY);
    while (s_pbkdf2_count >= PBKDF2_Q) {
        xSemaphoreGive(s_pbkdf2_lock);
        vTaskDelay(pdMS_TO_TICKS(10));
        xSemaphoreTake(s_pbkdf2_lock, portMAX_DELAY);
    }
    s_pbkdf2_q[s_pbkdf2_tail] = req;
    s_pbkdf2_tail = (s_pbkdf2_tail + 1) % PBKDF2_Q;
    s_pbkdf2_count++;
    xSemaphoreGive(s_pbkdf2_lock);
    xSemaphoreGive(s_pbkdf2_wake);

    xSemaphoreTake(req->done, portMAX_DELAY);
    int rc = req->rc;
    memcpy(out, req->out, PBKDF2_HASH_LEN);
    vSemaphoreDelete(req->done);
    free(req);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Record storage                                                            */
/* ------------------------------------------------------------------------- */

static bool parse_record_str(const char *json, auth_record_t *out)
{
    if (!json || !out) return false;
    cJSON *o = cJSON_Parse(json);
    if (!o || !cJSON_IsObject(o)) {
        if (o) cJSON_Delete(o);
        return false;
    }
    memset(out, 0, sizeof(*out));
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, "v");
    const cJSON *iter = cJSON_GetObjectItemCaseSensitive(o, "iter");
    const cJSON *salt = cJSON_GetObjectItemCaseSensitive(o, "salt");
    const cJSON *hash = cJSON_GetObjectItemCaseSensitive(o, "hash");
    const cJSON *def = cJSON_GetObjectItemCaseSensitive(o, "default");
    bool ok = v && cJSON_IsNumber(v) && v->valueint == 1 &&
              iter && cJSON_IsNumber(iter) && iter->valuedouble >= 1000 &&
              iter->valuedouble <= 20000000 &&
              salt && cJSON_IsString(salt) && strlen(salt->valuestring) == 32 &&
              hash && cJSON_IsString(hash) && strlen(hash->valuestring) == 64 &&
              def && cJSON_IsBool(def);
    if (ok) {
        out->valid = true;
        out->present = true;
        out->version = 1;
        out->iterations = (uint32_t)iter->valuedouble;
        strlcpy(out->salt_hex, salt->valuestring, sizeof(out->salt_hex));
        strlcpy(out->hash_hex, hash->valuestring, sizeof(out->hash_hex));
        out->is_default = cJSON_IsTrue(def);
        uint8_t tmp[32];
        ok = hex_decode(out->salt_hex, tmp, 16) && hex_decode(out->hash_hex, tmp, 32);
    }
    cJSON_Delete(o);
    return ok;
}

static esp_err_t write_account_record(const auth_record_t *rec)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return ESP_ERR_NO_MEM;
    cJSON_AddNumberToObject(o, "v", 1);
    cJSON_AddStringToObject(o, "alg", "pbkdf2-sha256");
    cJSON_AddNumberToObject(o, "iter", rec->iterations);
    cJSON_AddStringToObject(o, "salt", rec->salt_hex);
    cJSON_AddStringToObject(o, "hash", rec->hash_hex);
    cJSON_AddBoolToObject(o, "default", rec->is_default);
    char *s = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!s) return ESP_ERR_NO_MEM;
    nvs_handle_t h;
    esp_err_t err = nvs_open_from_partition(YB_CFG_NVS_PARTITION, NS_AUTH, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_str(h, KEY_ACCT, s);
        if (err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
    }
    cJSON_free(s);
    return err;
}

static esp_err_t write_factory_baseline(const auth_record_t *rec)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open_from_partition("nvs", NS_FACTORY, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    uint32_t ver = 1, iter = rec->iterations;
    err = nvs_set_u32(h, KEY_ADM_VER, ver);
    if (err == ESP_OK) err = nvs_set_u32(h, KEY_ADM_ITER, iter);
    if (err == ESP_OK) err = nvs_set_str(h, KEY_ADM_SALT, rec->salt_hex);
    if (err == ESP_OK) err = nvs_set_str(h, KEY_ADM_HASH, rec->hash_hex);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

static bool read_factory_baseline(void)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("nvs", NS_FACTORY, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    uint32_t ver = 0, iter = 0;
    char salt[33] = {0}, hash[65] = {0};
    size_t sl = sizeof(salt), hl = sizeof(hash);
    bool ok = nvs_get_u32(h, KEY_ADM_VER, &ver) == ESP_OK && ver == 1 &&
              nvs_get_u32(h, KEY_ADM_ITER, &iter) == ESP_OK &&
              iter >= 1000 && iter <= 20000000 &&
              nvs_get_str(h, KEY_ADM_SALT, salt, &sl) == ESP_OK &&
              nvs_get_str(h, KEY_ADM_HASH, hash, &hl) == ESP_OK;
    nvs_close(h);
    if (!ok || strlen(salt) != 32 || strlen(hash) != 64) return false;
    memset(&s_baseline, 0, sizeof(s_baseline));
    s_baseline.valid = true;
    s_baseline.present = true;
    s_baseline.version = ver;
    s_baseline.iterations = iter;
    strlcpy(s_baseline.salt_hex, salt, sizeof(s_baseline.salt_hex));
    strlcpy(s_baseline.hash_hex, hash, sizeof(s_baseline.hash_hex));
    s_baseline.is_default = true;
    uint8_t tmp[32];
    return hex_decode(s_baseline.salt_hex, tmp, 16) && hex_decode(s_baseline.hash_hex, tmp, 32);
}

static bool read_account_record(void)
{
    nvs_handle_t h;
    if (nvs_open_from_partition(YB_CFG_NVS_PARTITION, NS_AUTH, NVS_READONLY, &h) != ESP_OK) {
        return false; /* absent */
    }
    size_t len = 0;
    esp_err_t err = nvs_get_str(h, KEY_ACCT, NULL, &len);
    if (err != ESP_OK || len == 0 || len > 512) {
        nvs_close(h);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            return false;
        }
        s_account_corrupt = true;
        return false;
    }
    char *buf = malloc(len);
    if (!buf) {
        nvs_close(h);
        s_account_corrupt = true;
        return false;
    }
    size_t got = len;
    err = nvs_get_str(h, KEY_ACCT, buf, &got);
    nvs_close(h);
    bool ok = (err == ESP_OK) && parse_record_str(buf, &s_account);
    free(buf);
    if (!ok) {
        s_account_corrupt = true;
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Init                                                                      */
/* ------------------------------------------------------------------------- */

esp_err_t auth_init(void)
{
    if (s_initialized && s_state_lock && s_pbkdf2_task) return ESP_OK;
    if (!s_state_lock) s_state_lock = xSemaphoreCreateMutex();
    if (!s_pbkdf2_lock) s_pbkdf2_lock = xSemaphoreCreateMutex();
    if (!s_pbkdf2_wake) s_pbkdf2_wake = xSemaphoreCreateBinary();
    if (!s_state_lock || !s_pbkdf2_lock || !s_pbkdf2_wake) {
        if (s_state_lock) { vSemaphoreDelete(s_state_lock); s_state_lock = NULL; }
        if (s_pbkdf2_lock) { vSemaphoreDelete(s_pbkdf2_lock); s_pbkdf2_lock = NULL; }
        if (s_pbkdf2_wake) { vSemaphoreDelete(s_pbkdf2_wake); s_pbkdf2_wake = NULL; }
        return ESP_ERR_NO_MEM;
    }
    if (!s_pbkdf2_task) {
        if (xTaskCreate(pbkdf2_worker_task, "pbkdf2", 3072, NULL, 1, &s_pbkdf2_task) != pdPASS) {
            s_pbkdf2_task = NULL;
            vSemaphoreDelete(s_state_lock); s_state_lock = NULL;
            vSemaphoreDelete(s_pbkdf2_lock); s_pbkdf2_lock = NULL;
            vSemaphoreDelete(s_pbkdf2_wake); s_pbkdf2_wake = NULL;
            return ESP_ERR_NO_MEM;
        }
    }

    bool have_baseline = read_factory_baseline();
    if (!have_baseline) {
        /* Fresh flash without companion provisioning tool: create per-device
         * baseline once and persist it in the factory namespace. */
        uint8_t salt[PBKDF2_SALT_LEN];
        uint8_t hash[PBKDF2_HASH_LEN];
        esp_fill_random(salt, sizeof(salt));
        if (hash_password(YB_AUTH_DEFAULT_PASSWORD, salt, sizeof(salt),
                          PBKDF2_ITER_DEFAULT, hash) != 0) {
            ESP_LOGE(TAG, "failed to hash default admin password");
            return ESP_FAIL;
        }
        memset(&s_baseline, 0, sizeof(s_baseline));
        s_baseline.valid = true;
        s_baseline.present = true;
        s_baseline.version = 1;
        s_baseline.iterations = PBKDF2_ITER_DEFAULT;
        hex_encode(salt, sizeof(salt), s_baseline.salt_hex);
        hex_encode(hash, sizeof(hash), s_baseline.hash_hex);
        s_baseline.is_default = true;
        esp_err_t err = write_factory_baseline(&s_baseline);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "failed to persist factory admin baseline: %s", esp_err_to_name(err));
            return err;
        }
        ESP_LOGW(TAG, "no factory admin baseline found; bootstrapped factory baseline");
    }

    if (!read_account_record()) {
        if (s_account_corrupt) {
            ESP_LOGE(TAG, "account record corrupt; entering local recovery (login disabled)");
            memset(&s_account, 0, sizeof(s_account));
        } else {
            /* No account record yet: initialize from the factory baseline. */
            s_account = s_baseline;
            s_account.is_default = true;
            esp_err_t err = write_account_record(&s_account);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "failed to initialize account record: %s", esp_err_to_name(err));
                return err;
            }
        }
    }

    /* Migrate a still-default account (old 600000-iteration baseline) to the
     * current embedded work factor. The factory password is known for the
     * default flag, so this can be done without user interaction. */
    if (!s_account_corrupt && s_account.valid && s_account.is_default &&
        s_account.iterations != PBKDF2_ITER_DEFAULT) {
        uint8_t salt[PBKDF2_SALT_LEN], hash[PBKDF2_HASH_LEN];
        esp_fill_random(salt, sizeof(salt));
        if (hash_password(YB_AUTH_DEFAULT_PASSWORD, salt, sizeof(salt),
                          PBKDF2_ITER_DEFAULT, hash) == 0) {
            auth_record_t upgraded = s_account;
            upgraded.iterations = PBKDF2_ITER_DEFAULT;
            hex_encode(salt, sizeof(salt), upgraded.salt_hex);
            hex_encode(hash, sizeof(hash), upgraded.hash_hex);
            upgraded.is_default = true;
            esp_err_t e1 = write_factory_baseline(&upgraded);
            esp_err_t e2 = write_account_record(&upgraded);
            if (e1 == ESP_OK && e2 == ESP_OK) {
                s_baseline = upgraded;
                s_account = upgraded;
                ESP_LOGI(TAG, "migrated default account KDF to %u iterations",
                         (unsigned)PBKDF2_ITER_DEFAULT);
            } else {
                ESP_LOGW(TAG, "default account KDF migration failed: baseline=%s account=%s",
                         esp_err_to_name(e1), esp_err_to_name(e2));
            }
        }
    }
    s_initialized = true;
    return ESP_OK;
}

bool auth_ready(void)
{
    return s_initialized && s_state_lock != NULL && s_pbkdf2_task != NULL;
}

bool auth_account_corrupt(void)
{
    return s_account_corrupt;
}

bool auth_default_password_in_use(void)
{
    return !s_account_corrupt && s_account.is_default;
}

/* ------------------------------------------------------------------------- */
/* Rate limiting                                                             */
/* ------------------------------------------------------------------------- */

static int check_rate_limited_locked(const char *source_ip, int64_t now, int *retry_after)
{
    if (s_global_count >= GLOBAL_MAX_FAILS) {
        /* Failures stored in ring; wait until the oldest leaves the window. */
        int64_t oldest = s_global_fails[0];
        for (int i = 1; i < s_global_count; i++) {
            if (s_global_fails[i] < oldest) oldest = s_global_fails[i];
        }
        if (now - oldest < GLOBAL_WINDOW_MS) {
            int rem = (int)((GLOBAL_WINDOW_MS - (now - oldest) + 999) / 1000);
            if (rem < 1) rem = 1;
            if (retry_after) *retry_after = rem;
            return 1;
        }
        s_global_count = 0;
    }
    if (!source_ip) return 0;
    for (int i = 0; i < MAX_SRC_TRACK; i++) {
        src_track_t *t = &s_src_tracks[i];
        if (t->used && strcmp(t->ip, source_ip) == 0) {
            if (t->blocked_until_ms > now) {
                int rem = (int)((t->blocked_until_ms - now + 999) / 1000);
                if (retry_after) *retry_after = rem < 1 ? 1 : rem;
                return 1;
            }
            if (now - t->window_start_ms > SRC_WINDOW_MS) {
                t->window_start_ms = now;
                t->fails = 0;
            }
            return 0;
        }
    }
    return 0;
}

static void note_failure_locked(const char *source_ip, int64_t now)
{
    /* global sliding window: keep at most 10 recent failure timestamps */
    if (s_global_count < GLOBAL_MAX_FAILS) {
        s_global_fails[s_global_count++] = now;
    } else {
        int oldest_idx = 0;
        for (int i = 1; i < GLOBAL_MAX_FAILS; i++) {
            if (s_global_fails[i] < s_global_fails[oldest_idx]) oldest_idx = i;
        }
        s_global_fails[oldest_idx] = now;
    }
    if (!source_ip) return;
    src_track_t *slot = NULL;
    for (int i = 0; i < MAX_SRC_TRACK; i++) {
        if (s_src_tracks[i].used && strcmp(s_src_tracks[i].ip, source_ip) == 0) {
            slot = &s_src_tracks[i];
            break;
        }
    }
    if (!slot) {
        int oldest = 0;
        int64_t oldest_t = INT64_MAX;
        for (int i = 0; i < MAX_SRC_TRACK; i++) {
            if (!s_src_tracks[i].used) {
                slot = &s_src_tracks[i];
                break;
            }
            if (s_src_tracks[i].window_start_ms < oldest_t) {
                oldest_t = s_src_tracks[i].window_start_ms;
                oldest = i;
            }
        }
        if (!slot) slot = &s_src_tracks[oldest];
        memset(slot, 0, sizeof(*slot));
        slot->used = true;
        strlcpy(slot->ip, source_ip, sizeof(slot->ip));
        slot->window_start_ms = now;
    }
    if (now - slot->window_start_ms > SRC_WINDOW_MS) {
        slot->window_start_ms = now;
        slot->fails = 0;
    }
    slot->fails++;
    if (slot->fails >= SRC_MAX_FAILS) {
        slot->blocked_until_ms = now + SRC_COOLDOWN_MS;
        slot->fails = 0;
        slot->window_start_ms = now;
    }
}

static void note_success_locked(const char *source_ip)
{
    if (!source_ip) return;
    for (int i = 0; i < MAX_SRC_TRACK; i++) {
        if (s_src_tracks[i].used && strcmp(s_src_tracks[i].ip, source_ip) == 0) {
            s_src_tracks[i].fails = 0;
            s_src_tracks[i].window_start_ms = now_ms();
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Password verify / sessions                                                */
/* ------------------------------------------------------------------------- */

static bool verify_against_record(const auth_record_t *rec, const char *password,
                                  const char *source_ip, bool *rate_limited,
                                  int *retry_after_sec)
{
    (void)source_ip;
    if (!rec || !rec->valid) {
        if (rate_limited) *rate_limited = false;
        return false;
    }
    uint8_t salt[PBKDF2_SALT_LEN], expected[PBKDF2_HASH_LEN], actual[PBKDF2_HASH_LEN];
    if (!hex_decode(rec->salt_hex, salt, sizeof(salt)) ||
        !hex_decode(rec->hash_hex, expected, sizeof(expected))) {
        return false;
    }
    if (hash_password(password, salt, sizeof(salt), rec->iterations, actual) != 0) {
        return false;
    }
    return ct_equal(expected, actual, sizeof(expected));
}

bool auth_verify_password(const char *password, const char *source_ip,
                          bool *rate_limited, int *retry_after_sec)
{
    if (rate_limited) *rate_limited = false;
    if (retry_after_sec) *retry_after_sec = 0;
    if (!password || !s_state_lock) return false;
    int64_t now = now_ms();
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    if (s_account_corrupt || !s_account.valid || !s_initialized) {
        xSemaphoreGive(s_state_lock);
        return false;
    }
    int ra = 0;
    if (check_rate_limited_locked(source_ip, now, &ra)) {
        xSemaphoreGive(s_state_lock);
        if (rate_limited) *rate_limited = true;
        if (retry_after_sec) *retry_after_sec = ra;
        return false;
    }
    auth_record_t rec = s_account;
    xSemaphoreGive(s_state_lock);

    bool ok = verify_against_record(&rec, password, source_ip, NULL, NULL);
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    if (ok) {
        note_success_locked(source_ip);
    } else {
        note_failure_locked(source_ip, now);
    }
    xSemaphoreGive(s_state_lock);
    return ok;
}

auth_login_result_t auth_login(const char *username, const char *password,
                               const char *source_ip, auth_session_t *out,
                               int *retry_after_sec)
{
    if (retry_after_sec) *retry_after_sec = 0;
    if (!username || !password || !out) return AUTH_LOGIN_INVALID;
    if (!s_state_lock || !s_initialized) return AUTH_LOGIN_UNAVAILABLE;
    int64_t now = now_ms();

    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    if (!s_initialized || s_account_corrupt || !s_account.valid) {
        xSemaphoreGive(s_state_lock);
        return AUTH_LOGIN_UNAVAILABLE;
    }
    int ra = 0;
    if (check_rate_limited_locked(source_ip, now, &ra)) {
        xSemaphoreGive(s_state_lock);
        if (retry_after_sec) *retry_after_sec = ra;
        return AUTH_LOGIN_RATE_LIMITED;
    }
    auth_record_t rec = s_account;
    xSemaphoreGive(s_state_lock);

    bool user_ok = (strcmp(username, YB_AUTH_USERNAME) == 0);
    bool pass_ok = verify_against_record(&rec, password, source_ip, NULL, NULL);
    if (!user_ok || !pass_ok) {
        xSemaphoreTake(s_state_lock, portMAX_DELAY);
        note_failure_locked(source_ip, now);
        xSemaphoreGive(s_state_lock);
        return AUTH_LOGIN_INVALID;
    }

    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    note_success_locked(source_ip);
    /* Lazily upgrade accounts that still carry an older KDF work factor.
     * This only runs once after the password has already been verified. */
    if (rec.iterations != PBKDF2_ITER_DEFAULT) {
        uint8_t salt[PBKDF2_SALT_LEN], hash[PBKDF2_HASH_LEN];
        esp_fill_random(salt, sizeof(salt));
        if (hash_password(password, salt, sizeof(salt), PBKDF2_ITER_DEFAULT, hash) == 0) {
            auth_record_t upgraded = rec;
            upgraded.iterations = PBKDF2_ITER_DEFAULT;
            hex_encode(salt, sizeof(salt), upgraded.salt_hex);
            hex_encode(hash, sizeof(hash), upgraded.hash_hex);
            uint32_t old_iter = rec.iterations;
            if (write_account_record(&upgraded) == ESP_OK) {
                s_account = upgraded;
                ESP_LOGI(TAG, "upgraded account KDF %u -> %u iterations",
                         (unsigned)old_iter, (unsigned)PBKDF2_ITER_DEFAULT);
            }
        }
    }
    /* pick slot: free, else oldest last_ms */
    int slot = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!s_sessions[i].valid) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        slot = 0;
        for (int i = 1; i < MAX_SESSIONS; i++) {
            if (s_sessions[i].last_ms < s_sessions[slot].last_ms) slot = i;
        }
    }
    session_t *s = &s_sessions[slot];
    memset(s, 0, sizeof(*s));
    s->valid = true;
    random_hex(s->id, 32);
    random_hex(s->csrf, 32);
    s->default_pw = s_account.is_default;
    s->created_ms = now;
    s->last_ms = now;
    strlcpy(out->session_id, s->id, sizeof(out->session_id));
    strlcpy(out->csrf_token, s->csrf, sizeof(out->csrf_token));
    out->default_password = s->default_pw;
    xSemaphoreGive(s_state_lock);
    return AUTH_LOGIN_OK;
}

static session_t *find_session_locked(const char *session_id, int64_t now, bool touch)
{
    if (!session_id || session_id[0] == '\0') return NULL;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        session_t *s = &s_sessions[i];
        if (!s->valid || strcmp(s->id, session_id) != 0) continue;
        if (now - s->created_ms > SESSION_ABS_MS || now - s->last_ms > SESSION_IDLE_MS) {
            memset(s, 0, sizeof(*s));
            return NULL;
        }
        if (touch) s->last_ms = now;
        return s;
    }
    return NULL;
}

bool auth_validate_session(const char *session_id, bool touch)
{
    if (!s_state_lock) return false;
    int64_t now = now_ms();
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    session_t *s = find_session_locked(session_id, now, touch);
    bool ok = s != NULL && s->default_pw == s_account.is_default;
    xSemaphoreGive(s_state_lock);
    return ok;
}

void auth_logout(const char *session_id)
{
    if (!s_state_lock || !session_id) return;
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (s_sessions[i].valid && strcmp(s_sessions[i].id, session_id) == 0) {
            memset(&s_sessions[i], 0, sizeof(s_sessions[i]));
        }
    }
    xSemaphoreGive(s_state_lock);
}

void auth_logout_all(void)
{
    if (!s_state_lock) return;
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    memset(s_sessions, 0, sizeof(s_sessions));
    memset(s_confirms, 0, sizeof(s_confirms));
    xSemaphoreGive(s_state_lock);
}

bool auth_session_csrf(const char *session_id, char out[65])
{
    if (!s_state_lock || !session_id || !out) return false;
    int64_t now = now_ms();
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    session_t *s = find_session_locked(session_id, now, false);
    bool ok = false;
    if (s) {
        strlcpy(out, s->csrf, 65);
        ok = true;
    }
    xSemaphoreGive(s_state_lock);
    return ok;
}

bool auth_change_password(const char *session_id, const char *current_password,
                          const char *new_password, char *err_code, size_t code_sz,
                          char *err_msg, size_t msg_sz)
{
    if (err_code && code_sz) err_code[0] = '\0';
    if (err_msg && msg_sz) err_msg[0] = '\0';
    if (!session_id || !current_password || !new_password) {
        if (err_code && code_sz) strlcpy(err_code, "INVALID_REQUEST", code_sz);
        return false;
    }
    if (!auth_validate_session(session_id, true)) {
        if (err_code && code_sz) strlcpy(err_code, "UNAUTHORIZED", code_sz);
        return false;
    }
    size_t nlen = strlen(new_password);
    if (nlen < 12 || nlen > 64 || !utf8_valid((const uint8_t *)new_password, nlen)) {
        if (err_code && code_sz) strlcpy(err_code, "PASSWORD_POLICY", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "新密码长度需为 12～64 字节 UTF-8", msg_sz);
        return false;
    }
    if (strcmp(new_password, YB_AUTH_DEFAULT_PASSWORD) == 0) {
        if (err_code && code_sz) strlcpy(err_code, "PASSWORD_DEFAULT", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "新密码不能等于默认密码", msg_sz);
        return false;
    }
    if (strcmp(new_password, current_password) == 0) {
        if (err_code && code_sz) strlcpy(err_code, "PASSWORD_SAME", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "新密码不能与当前密码相同", msg_sz);
        return false;
    }

    auth_record_t rec;
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    if (s_account_corrupt || !s_account.valid) {
        xSemaphoreGive(s_state_lock);
        if (err_code && code_sz) strlcpy(err_code, "ACCOUNT_RECOVERY_REQUIRED", code_sz);
        return false;
    }
    rec = s_account;
    xSemaphoreGive(s_state_lock);

    if (!verify_against_record(&rec, current_password, NULL, NULL, NULL)) {
        if (err_code && code_sz) strlcpy(err_code, "INVALID_CURRENT_PASSWORD", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "当前密码不正确", msg_sz);
        return false;
    }

    uint8_t salt[PBKDF2_SALT_LEN], hash[PBKDF2_HASH_LEN];
    esp_fill_random(salt, sizeof(salt));
    if (hash_password(new_password, salt, sizeof(salt), PBKDF2_ITER_DEFAULT, hash) != 0) {
        if (err_code && code_sz) strlcpy(err_code, "HASH_FAILED", code_sz);
        return false;
    }
    auth_record_t next = rec;
    next.iterations = PBKDF2_ITER_DEFAULT;
    hex_encode(salt, sizeof(salt), next.salt_hex);
    hex_encode(hash, sizeof(hash), next.hash_hex);
    next.is_default = false;
    next.valid = true;
    next.present = true;

    esp_err_t err = write_account_record(&next);
    if (err != ESP_OK) {
        if (err_code && code_sz) strlcpy(err_code, "STORAGE_FAILED", code_sz);
        return false;
    }
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    s_account = next;
    memset(s_sessions, 0, sizeof(s_sessions));
    memset(s_confirms, 0, sizeof(s_confirms));
    xSemaphoreGive(s_state_lock);
    ESP_LOGI(TAG, "admin password changed; all sessions revoked");
    return true;
}

/* ------------------------------------------------------------------------- */
/* Confirmation tickets                                                      */
/* ------------------------------------------------------------------------- */

static bool known_action(const char *action)
{
    static const char *const actions[] = {
        "wifi_forget", "tunnel_confirm_network", "tunnel_identity",
        "restore", "ota", "reboot", "reset",
    };
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
        if (strcmp(action, actions[i]) == 0) return true;
    }
    return false;
}

esp_err_t auth_confirm_create(const char *session_id, const char *action,
                              const char *password, const char *source_ip,
                              uint32_t revision, char out_token[65],
                              char *err_code, size_t code_sz,
                              char *err_msg, size_t msg_sz)
{
    if (err_code && code_sz) err_code[0] = '\0';
    if (err_msg && msg_sz) err_msg[0] = '\0';
    if (!session_id || !action || !password || !out_token || !known_action(action) ||
        !auth_validate_session(session_id, true)) {
        if (err_code && code_sz) strlcpy(err_code, "INVALID_REQUEST", code_sz);
        return ESP_ERR_INVALID_ARG;
    }
    bool rate_limited = false;
    int retry = 0;
    if (!auth_verify_password(password, source_ip, &rate_limited, &retry)) {
        if (rate_limited) {
            if (err_code && code_sz) strlcpy(err_code, "RATE_LIMITED", code_sz);
            if (err_msg && msg_sz) strlcpy(err_msg, "尝试过于频繁，请稍后再试", msg_sz);
            return ESP_ERR_INVALID_STATE;
        }
        if (err_code && code_sz) strlcpy(err_code, "INVALID_PASSWORD", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "密码不正确", msg_sz);
        return ESP_ERR_INVALID_ARG;
    }
    int64_t now = now_ms();
    char token[65];
    random_hex(token, 32);
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    confirm_t *slot = NULL;
    for (int i = 0; i < MAX_CONFIRMS; i++) {
        if (!s_confirms[i].used || s_confirms[i].expires_ms <= now) {
            slot = &s_confirms[i];
            break;
        }
    }
    if (!slot) {
        int oldest = 0;
        for (int i = 1; i < MAX_CONFIRMS; i++) {
            if (s_confirms[i].expires_ms < s_confirms[oldest].expires_ms) oldest = i;
        }
        slot = &s_confirms[oldest];
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    strlcpy(slot->token, token, sizeof(slot->token));
    strlcpy(slot->session_id, session_id, sizeof(slot->session_id));
    strlcpy(slot->action, action, sizeof(slot->action));
    slot->revision = revision;
    slot->expires_ms = now + CONFIRM_TTL_MS;
    xSemaphoreGive(s_state_lock);
    strlcpy(out_token, token, 65);
    return ESP_OK;
}

bool auth_confirm_consume(const char *session_id, const char *action,
                          uint32_t revision, const char *token)
{
    if (!session_id || !action || !token || strlen(token) != 64 || !s_state_lock) return false;
    int64_t now = now_ms();
    bool ok = false;
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    for (int i = 0; i < MAX_CONFIRMS; i++) {
        confirm_t *c = &s_confirms[i];
        if (!c->used) continue;
        if (c->expires_ms <= now) {
            memset(c, 0, sizeof(*c));
            continue;
        }
        if (strcmp(c->session_id, session_id) == 0 &&
            strcmp(c->action, action) == 0 &&
            c->revision == revision &&
            ct_equal(c->token, token, 64)) {
            memset(c, 0, sizeof(*c));
            ok = true;
            break;
        }
    }
    xSemaphoreGive(s_state_lock);
    return ok;
}

esp_err_t auth_factory_reset(void)
{
    if (!s_initialized || !s_baseline.valid || !s_state_lock) return ESP_ERR_INVALID_STATE;
    auth_record_t rec = s_baseline;
    rec.is_default = true;
    rec.valid = true;
    rec.present = true;
    esp_err_t err = write_account_record(&rec);
    if (err != ESP_OK) return err;
    xSemaphoreTake(s_state_lock, portMAX_DELAY);
    s_account = rec;
    s_account_corrupt = false;
    memset(s_sessions, 0, sizeof(s_sessions));
    memset(s_confirms, 0, sizeof(s_confirms));
    xSemaphoreGive(s_state_lock);
    return ESP_OK;
}
