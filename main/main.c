#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "board_config.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_app_desc.h"
#include "nvs_flash.h"
#include "mdns.h"
#if YB_BOARD_HAS_TEMP_SENSOR
#include "driver/temperature_sensor.h"
#endif
#if YB_BOARD_HAS_BOOT_BUTTON
#include "driver/gpio.h"
#endif

#include "board_info.h"
#include "led_rgb.h"
#include "wifi_mgr.h"
#include "web_server.h"
#include "device_identity.h"
#include "config_store.h"
#include "auth.h"
#include "jobs.h"
#include "system_manager.h"
#include "net_tools.h"
#include "tunnel_client.h"
#include "scheduler.h"
#include "ota_manager.h"

static const char *TAG = "app";

static bool s_mdns_started;
static bool s_system_ready;
static bool s_ota_paused;
static volatile bool s_reset_in_progress;
static int64_t s_last_service_retry_ms;

/* ------------------------------------------------------------------------- */
/* Providers for components                                                  */
/* ------------------------------------------------------------------------- */

static void start_mdns(void)
{
    if (s_mdns_started) return;
    const char *full = device_identity_hostname();
    char host[64];
    strlcpy(host, full, sizeof(host));
    size_t n = strlen(host);
    if (n > 6 && strcmp(host + n - 6, ".local") == 0) host[n - 6] = '\0';
    esp_err_t err = mdns_init();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "mdns_init failed: %s", esp_err_to_name(err));
        return;
    }
    mdns_hostname_set(host);
    mdns_instance_name_set("YeeBox");
    mdns_service_add(NULL, "_https", "_tcp", 443, NULL, 0);
    s_mdns_started = true;
    ESP_LOGI(TAG, "mDNS hostname: %s.local", host);
}

static void main_wifi_net_event(bool up, void *arg)
{
    (void)arg;
    if (up) {
        system_time_network_event(true);
        tunnel_client_notify_network_event(true);
        start_mdns();
    } else {
        system_time_network_event(false);
        tunnel_client_notify_network_event(false);
    }
}

static bool main_tunnel_wifi_info(char *profile_id, size_t pid_sz,
                                  char *prefix, size_t prefix_sz,
                                  char *sta_ip, size_t ip_sz, void *arg)
{
    (void)arg;
    return wifi_mgr_get_wifi_info(profile_id, pid_sz, prefix, prefix_sz, sta_ip, ip_sz);
}

static bool main_net_tools_info(char *sta_ip, size_t ip_sz, char *prefix, size_t prefix_sz,
                                void *arg)
{
    (void)arg;
    return wifi_mgr_get_sta_info(sta_ip, ip_sz, prefix, prefix_sz);
}

static bool main_sched_env(bool *sta_online, int *active_sessions, void *arg)
{
    (void)arg;
    if (sta_online) *sta_online = wifi_mgr_is_sta_online();
    if (active_sessions) {
        *active_sessions = tunnel_client_active_session_count() +
                           tunnel_client_pending_session_count();
    }
    return true;
}

static yb_job_t *main_sched_scan_submit(const cJSON *params, const char *task_id,
                                        yb_job_done_cb_t cb, void *arg)
{
    (void)task_id;
    char ec[32] = {0};
    int status = 0, retry = 0;
    return wifi_mgr_scan_submit(params, 0, cb, arg, ec, sizeof(ec), &status, &retry);
}

static bool main_services_ready(void)
{
    return system_manager_ready() && jobs_ready() && auth_ready() && scheduler_ready() &&
           net_tools_ready() && tunnel_client_is_ready() && wifi_mgr_is_ready() &&
           web_server_running();
}

/* Called from the system protection task roughly once per second.  Failed
 * critical allocations are reclaimed by their init functions and retried only
 * after a cooldown, so a transient low-memory condition can recover without a
 * reboot while the HTTPS management server stays reachable. */
static void main_service_retry_cb(void)
{
    int64_t now = esp_timer_get_time() / 1000;
    tunnel_client_sample_rates();
    if (now - s_last_service_retry_ms < 5000) return;
    s_last_service_retry_ms = now;
    bool changed = false;
    if (!system_manager_ready() && system_manager_init() == ESP_OK) changed = true;
    if (!auth_ready() && auth_init() == ESP_OK) changed = true;
    if (!jobs_ready() && jobs_init() == ESP_OK) changed = true;
    if (!net_tools_ready() && net_tools_init() == ESP_OK) changed = true;
    if (!scheduler_ready() && scheduler_init() == ESP_OK) changed = true;
    if (!tunnel_client_is_ready() && tunnel_client_init() == ESP_OK) {
        tunnel_client_notify_config_changed();
        changed = true;
    }
    if (changed) {
        ESP_LOGI(TAG, "recovered critical service(s)");
        syslog_add(ESP_LOG_INFO, "app", "service_recovered", "OK", "", "", -1, NULL);
    }
}

static void main_status_provider(cJSON *root, void *arg)
{
    (void)arg;
    /* Status is served by httpd. Look up only permanent tasks by name,
     * never transient DNS/relay tasks that can exit during the read. */
    cJSON *stacks = cJSON_AddObjectToObject(root, "stackMinFreeBytes");
    if (stacks) {
        static const char *const names[] = {
            "jobs", "wifi_mgr", "scheduler", "sys_protect", "time_mon", "pbkdf2", "button",
#if YB_BOARD_HAS_RGB
            "led_rgb",
#endif
        };
        cJSON_AddNumberToObject(stacks, "https", uxTaskGetStackHighWaterMark(NULL));
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            TaskHandle_t task = xTaskGetHandle(names[i]);
            if (task) cJSON_AddNumberToObject(stacks, names[i], uxTaskGetStackHighWaterMark(task));
        }
        tunnel_client_add_stack_metrics(stacks);
    }
    cJSON *wifi = wifi_mgr_status_json();
    if (wifi) cJSON_AddItemToObject(root, "wifi", wifi);
    cJSON *tun = tunnel_client_status_json();
    if (tun) cJSON_AddItemToObject(root, "tunnel", tun);
    cJSON *svc = cJSON_CreateObject();
    if (svc) {
        cJSON_AddBoolToObject(svc, "system", system_manager_ready());
        cJSON_AddBoolToObject(svc, "jobs", jobs_ready());
        cJSON_AddBoolToObject(svc, "auth", auth_ready());
        cJSON_AddBoolToObject(svc, "scheduler", scheduler_ready());
        cJSON_AddBoolToObject(svc, "netTools", net_tools_ready());
        cJSON_AddBoolToObject(svc, "tunnel", tunnel_client_is_ready());
        cJSON_AddBoolToObject(svc, "wifi", wifi_mgr_is_ready());
        cJSON_AddBoolToObject(svc, "web", web_server_running());
        cJSON_AddItemToObject(root, "services", svc);
    }
    cJSON_AddBoolToObject(root, "criticalReady", main_services_ready());
#if YB_BOARD_HAS_TEMP_SENSOR
    float temp = 0;
    if (board_read_temp(&temp)) {
        cJSON_ReplaceItemInObjectCaseSensitive(root, "temperature", cJSON_CreateNumber(temp));
    }
#endif
}

static int main_free_sockets(void *arg)
{
    (void)arg;
    int used = 3 + 1 + 1 + 2; /* httpd internal + control + management + AP/DHCP reserve */
    used += 2 * (tunnel_client_active_session_count() +
                 tunnel_client_pending_session_count());
    int free_s = CONFIG_LWIP_MAX_SOCKETS - used;
    if (free_s < 0) free_s = 0;
    if (free_s > CONFIG_LWIP_MAX_SOCKETS) free_s = CONFIG_LWIP_MAX_SOCKETS;
    return free_s;
}

static int main_session_count(void *arg)
{
    (void)arg;
    return tunnel_client_active_session_count() + tunnel_client_pending_session_count();
}

/* ------------------------------------------------------------------------- */
/* OTA pause / boot confirmation                                             */
/* ------------------------------------------------------------------------- */

static void ota_pause_cb(void *arg)
{
    (void)arg;
    s_ota_paused = true;
    scheduler_set_paused(true);
    tunnel_client_set_suspended(true);
}

static void ota_resume_cb(void *arg)
{
    (void)arg;
    if (!s_ota_paused) return;
    s_ota_paused = false;
    scheduler_set_paused(false);
    tunnel_client_set_suspended(false);
}

static bool ota_selfcheck_cb(void *arg)
{
    (void)arg;
    if (!s_system_ready) return false;
    if (!web_server_running()) return false;
    if (config_store_is_recovery()) return false;
    if (!system_hardware_ok()) return false;
    /* OTA confirmation requires all critical tasks/queues to be ready. */
    if (!system_manager_ready() || !jobs_ready() || !auth_ready() ||
        !scheduler_ready() || !net_tools_ready() || !tunnel_client_is_ready() ||
        !wifi_mgr_is_ready()) {
        return false;
    }
    return true;
}

static void ota_boot_confirmed_cb(void *arg)
{
    (void)arg;
    s_ota_paused = false;
    scheduler_set_paused(false);
    tunnel_client_set_suspended(false);
    ESP_LOGI(TAG, "boot confirmed: tunneling and scheduler resumed");
    syslog_add(ESP_LOG_INFO, "app", "boot_confirmed", "OK", "", "", -1, NULL);
}

/* ------------------------------------------------------------------------- */
/* Factory reset                                                             */
/* ------------------------------------------------------------------------- */

static void factory_reset_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(150));
    system_set_maintenance_lock(true);
    scheduler_set_paused(true);
    tunnel_client_set_suspended(true);
    esp_err_t err = config_store_factory_reset();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "factory reset config wipe failed: %s", esp_err_to_name(err));
    }
    err = auth_factory_reset();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "factory reset account restore failed: %s", esp_err_to_name(err));
    }
    syslog_add(ESP_LOG_WARN, "system", "factory_reset", "OK", "", "", -1, NULL);
    vTaskDelay(pdMS_TO_TICKS(300));
    esp_restart();
    vTaskDelete(NULL);
}

void app_schedule_factory_reset(void)
{
    if (s_reset_in_progress) return;
    s_reset_in_progress = true;
    if (xTaskCreate(factory_reset_task, "factory_reset", 4096, NULL, 4, NULL) != pdPASS) {
        s_reset_in_progress = false;
        ESP_LOGE(TAG, "factory reset task creation failed");
    }
}

/* ------------------------------------------------------------------------- */
/* BOOT button (release-based dispatch)                                      */
/* ------------------------------------------------------------------------- */

#if YB_BOARD_HAS_BOOT_BUTTON
static void button_task(void *arg)
{
    (void)arg;
    const int gpio = YB_BOARD_BOOT_GPIO;
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << gpio,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&io);

    /* Ignore any press held during reset/boot. */
    while (gpio_get_level(gpio) == 0) {
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    int last_raw = 1;
    int stable = 0;
    bool pressed = false;
    int64_t press_start = 0;
    bool confirm_mode = false;
    int64_t confirm_deadline = 0;
#if YB_BOARD_HAS_RGB
    led_state_t saved_led = {0};
    bool saved_valid = false;
#endif

    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(20));
        int level = gpio_get_level(gpio);
        if (level != last_raw) {
            last_raw = level;
            stable = 0;
            continue;
        }
        if (++stable < 3) continue;
        int64_t now = esp_timer_get_time() / 1000;
        if (confirm_mode && now > confirm_deadline) {
            confirm_mode = false;
            ESP_LOGI(TAG, "BOOT factory reset confirmation timed out");
        }
        if (level == 0 && !pressed) {
            pressed = true;
            press_start = now;
        } else if (level == 1 && pressed) {
            pressed = false;
            int64_t dur = now - press_start;
            if (confirm_mode) {
                if (dur < 1500) {
                    confirm_mode = false;
                    ESP_LOGW(TAG, "BOOT: factory reset confirmed");
                    app_schedule_factory_reset();
                } else if (dur >= 5000) {
                    confirm_mode = false;
                    wifi_mgr_open_ap_window(false);
                }
            } else if (dur >= 12000) {
                confirm_mode = true;
                confirm_deadline = now + 10000;
                ESP_LOGW(TAG, "BOOT long-press 12s: short press within 10s to confirm factory reset");
                syslog_add(ESP_LOG_WARN, "system", "reset_confirm_window", "OK", "", "", -1, NULL);
            } else if (dur >= 5000) {
                ESP_LOGI(TAG, "BOOT long-press: opening provisioning AP window");
                wifi_mgr_open_ap_window(false);
            } else if (dur >= 50) {
#if YB_BOARD_HAS_RGB
                led_state_t st;
                led_rgb_get_state(&st);
                if (st.mode == LED_MODE_OFF) {
                    led_rgb_set_mode(saved_valid ? saved_led.mode : LED_MODE_RAINBOW);
                } else {
                    saved_led = st;
                    saved_valid = true;
                    led_rgb_set_mode(LED_MODE_OFF);
                }
#endif
            }
        }
    }
}
#endif

/* ------------------------------------------------------------------------- */
/* app_main                                                                  */
/* ------------------------------------------------------------------------- */

static void nvs_init_no_erase(void)
{
    esp_err_t err = nvs_flash_init();
    if (err != ESP_OK) {
        /* Never auto-erase NVS on abnormal state; report and continue. */
        ESP_LOGE(TAG, "nvs_flash_init failed: %s (not erasing)", esp_err_to_name(err));
    }
}

void app_main(void)
{
    const esp_app_desc_t *desc = esp_app_get_description();
    ESP_LOGI(TAG, "YeeBox %s (%s) board=%s layout=%s",
             desc ? desc->version : "?", desc ? desc->project_name : "?",
             YB_BOARD_ID, YB_BOARD_LAYOUT_ID);

    nvs_init_no_erase();
    ESP_ERROR_CHECK(esp_netif_init());
    esp_err_t ev_err = esp_event_loop_create_default();
    if (ev_err != ESP_OK && ev_err != ESP_ERR_INVALID_STATE) {
        ESP_ERROR_CHECK(ev_err);
    }

    ESP_ERROR_CHECK(config_store_init());
    if (device_identity_init() != ESP_OK) {
        ESP_LOGE(TAG, "management identity unavailable; HTTPS may not start");
    }
    board_info_log_banner();
    esp_err_t init_err = system_manager_init();
    if (init_err != ESP_OK) {
        ESP_LOGE(TAG, "system manager init failed: %s", esp_err_to_name(init_err));
    }
    system_manager_set_retry_cb(main_service_retry_cb);
    if ((init_err = auth_init()) != ESP_OK) {
        ESP_LOGE(TAG, "auth init failed: %s", esp_err_to_name(init_err));
    }
    if ((init_err = jobs_init()) != ESP_OK) {
        ESP_LOGE(TAG, "jobs init failed: %s", esp_err_to_name(init_err));
    }

    /* OTA manager first so boot confirmation gating can pause services. */
    if ((init_err = ota_manager_init()) != ESP_OK) {
        ESP_LOGE(TAG, "OTA manager init failed: %s", esp_err_to_name(init_err));
    }
    ota_manager_set_pause_callbacks(ota_pause_cb, ota_resume_cb, NULL);
    ota_manager_set_selfcheck_cb(ota_selfcheck_cb, NULL);
    ota_manager_set_boot_confirmed_cb(ota_boot_confirmed_cb, NULL);
    bool pending_verify = false;
    cJSON *ost = ota_manager_status_json();
    if (ost) {
        const cJSON *jst = cJSON_GetObjectItemCaseSensitive(ost, "state");
        pending_verify = jst && cJSON_IsString(jst) && strcmp(jst->valuestring, "pending_verify") == 0;
        cJSON_Delete(ost);
    }
    if (pending_verify) {
        s_ota_paused = true;
        scheduler_set_paused(true);
        tunnel_client_set_suspended(true);
    }

    led_rgb_init(YB_BOARD_HAS_RGB ? YB_BOARD_RGB_GPIO : -1);
    if ((init_err = net_tools_init()) != ESP_OK) {
        ESP_LOGE(TAG, "net tools init failed: %s", esp_err_to_name(init_err));
    }
    net_tools_set_network_provider(main_net_tools_info, NULL);

    tunnel_client_set_wifi_provider(main_tunnel_wifi_info, NULL);
    if ((init_err = tunnel_client_init()) != ESP_OK) {
        ESP_LOGE(TAG, "tunnel client init failed: %s", esp_err_to_name(init_err));
    }
    tunnel_client_notify_config_changed();

    scheduler_set_environment_provider(main_sched_env, NULL);
    scheduler_set_scan_submitter(main_sched_scan_submit);
    if ((init_err = scheduler_init()) != ESP_OK) {
        ESP_LOGE(TAG, "scheduler init failed: %s", esp_err_to_name(init_err));
    }
    if (pending_verify) scheduler_set_paused(true);

    system_manager_register_status_provider(main_status_provider, NULL);
    system_manager_register_socket_provider(main_free_sockets, NULL);
    system_manager_register_session_provider(main_session_count, NULL);

    wifi_mgr_set_net_event_cb(main_wifi_net_event, NULL);
    wifi_mgr_set_active_session_provider(main_session_count, NULL);
    wifi_mgr_set_cert_fingerprint(device_identity_fingerprint());
    if ((init_err = wifi_mgr_init()) != ESP_OK) {
        ESP_LOGE(TAG, "wifi manager init failed: %s", esp_err_to_name(init_err));
    }

    if (web_server_start() != ESP_OK) {
        ESP_LOGE(TAG, "HTTPS management server failed to start");
        syslog_add(ESP_LOG_ERROR, "web", "start_failed", "LOW_RESOURCE", "", "", -1, NULL);
    }

#if YB_BOARD_HAS_BOOT_BUTTON
    if (xTaskCreate(button_task, "button", 2560, NULL, 3, NULL) != pdPASS) {
        ESP_LOGW(TAG, "button task creation failed");
    }
#endif

    s_system_ready = true;
    ESP_LOGI(TAG, "Ready. Management: https://%s/ or https://<station-ip>/",
             device_identity_hostname());
}
