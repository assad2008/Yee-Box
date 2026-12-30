#include "device_identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config_store.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "nvs.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/ecp.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509.h"
#include "mbedtls/md.h"
#include "mbedtls/pem.h"

static const char *TAG = "identity";
#define NS_FACTORY "yb_factory"

static char s_tunnel_id[17];
static bool s_tunnel_id_ready;
static esp_err_t s_tunnel_id_err = ESP_ERR_INVALID_STATE;

/* Stable 16-char Base32 tunnel device id backed by nvs/yb_factory key
 * "tunnel_id". Generation/verification lives in config_store so the web UI,
 * probe and runtime connection all share one implementation and one lock. */
esp_err_t device_identity_tunnel_id(char out[17])
{
    if (out) out[0] = '\0';
    if (s_tunnel_id_ready) {
        if (out) memcpy(out, s_tunnel_id, 17);
        return ESP_OK;
    }
    if (s_tunnel_id_err != ESP_ERR_INVALID_STATE) {
        return s_tunnel_id_err;
    }
    char buf[17] = {0};
    esp_err_t err = config_store_tunnel_id(buf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "tunnel_id unavailable: %s", esp_err_to_name(err));
        s_tunnel_id_err = err;
        return err;
    }
    memcpy(s_tunnel_id, buf, 17);
    s_tunnel_id_ready = true;
    s_tunnel_id_err = ESP_OK;
    if (out) memcpy(out, s_tunnel_id, 17);
    return ESP_OK;
}
#define CERT_PEM_CAP 3072u
#define KEY_PEM_CAP  1024u

static char *s_cert;
static char *s_key;
static char s_hostname[64];
static char s_fingerprint[65];
static bool s_ready;

static bool nvs_read_str(const char *key, char *out, size_t cap)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("nvs", NS_FACTORY, NVS_READONLY, &h) != ESP_OK) return false;
    size_t len = cap;
    esp_err_t err = nvs_get_str(h, key, out, &len);
    nvs_close(h);
    return err == ESP_OK && out[0] != '\0';
}

static bool nvs_write_str(const char *key, const char *val)
{
    nvs_handle_t h;
    if (nvs_open_from_partition("nvs", NS_FACTORY, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_str(h, key, val);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

static void compute_fingerprint(const char *pem)
{
    /* Decode only the first certificate. mbedTLS owns the temporary DER
     * buffer until pem_free, so no boot-only arrays remain in DRAM. */
    mbedtls_pem_context ctx;
    mbedtls_pem_init(&ctx);
    size_t consumed = 0;
    int ret = mbedtls_pem_read_buffer(&ctx, "-----BEGIN CERTIFICATE-----",
                                      "-----END CERTIFICATE-----",
                                      (const unsigned char *)pem, NULL, 0, &consumed);
    uint8_t hash[32];
    if (ret == 0) {
        size_t len = 0;
        const unsigned char *der = mbedtls_pem_get_buffer(&ctx, &len);
        ret = mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), der, len, hash);
    }
    mbedtls_pem_free(&ctx);
    if (ret != 0) {
        ESP_LOGW(TAG, "certificate fingerprint unavailable: %d", ret);
        return;
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        s_fingerprint[i * 2] = hex[hash[i] >> 4];
        s_fingerprint[i * 2 + 1] = hex[hash[i] & 0x0F];
    }
    s_fingerprint[64] = '\0';
}

static esp_err_t generate_identity(void)
{
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context pk;
    mbedtls_x509write_cert crt;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&pk);
    mbedtls_x509write_crt_init(&crt);

    const char *pers = "yeebox-identity";
    int ret = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                    (const unsigned char *)pers, strlen(pers));
    if (ret != 0) goto out;
    ret = mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (ret != 0) goto out;
    ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk),
                              mbedtls_ctr_drbg_random, &drbg);
    if (ret != 0) goto out;

    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    unsigned char ser[16];
    esp_fill_random(ser, sizeof(ser));
    ser[0] = (ser[0] & 0x7F) | 0x01;
    ret = mbedtls_x509write_crt_set_serial_raw(&crt, ser, sizeof(ser));
    if (ret != 0) goto out;

    char name[96];
    snprintf(name, sizeof(name), "CN=%s,O=YeeBox", s_hostname);
    ret = mbedtls_x509write_crt_set_subject_name(&crt, name);
    if (ret != 0) goto out;
    ret = mbedtls_x509write_crt_set_issuer_name(&crt, name);
    if (ret != 0) goto out;
    mbedtls_x509write_crt_set_subject_key(&crt, &pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &pk);
    ret = mbedtls_x509write_crt_set_validity(&crt, "20240101000000", "20440101000000");
    if (ret != 0) goto out;
    ret = mbedtls_x509write_crt_set_basic_constraints(&crt, 0, 0);
    if (ret != 0) goto out;
    ret = mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    if (ret != 0) goto out;

    /* SAN: DNS hostname + 192.168.4.1 / 192.168.50.1 / 172.20.4.1 */
    static const uint8_t ip1[4] = { 192, 168, 4, 1 };
    static const uint8_t ip2[4] = { 192, 168, 50, 1 };
    static const uint8_t ip3[4] = { 172, 20, 4, 1 };
    mbedtls_x509_san_list san[4];
    memset(san, 0, sizeof(san));
    san[0].node.type = MBEDTLS_X509_SAN_DNS_NAME;
    san[0].node.san.unstructured_name.p = (unsigned char *)s_hostname;
    san[0].node.san.unstructured_name.len = strlen(s_hostname);
    san[0].next = &san[1];
    san[1].node.type = MBEDTLS_X509_SAN_IP_ADDRESS;
    san[1].node.san.unstructured_name.p = (unsigned char *)ip1;
    san[1].node.san.unstructured_name.len = 4;
    san[1].next = &san[2];
    san[2].node.type = MBEDTLS_X509_SAN_IP_ADDRESS;
    san[2].node.san.unstructured_name.p = (unsigned char *)ip2;
    san[2].node.san.unstructured_name.len = 4;
    san[2].next = &san[3];
    san[3].node.type = MBEDTLS_X509_SAN_IP_ADDRESS;
    san[3].node.san.unstructured_name.p = (unsigned char *)ip3;
    san[3].node.san.unstructured_name.len = 4;
    ret = mbedtls_x509write_crt_set_subject_alternative_name(&crt, &san[0]);
    if (ret != 0) goto out;

    /* app_main is the sole writer until both PEMs are ready. */
    memset(s_cert, 0, CERT_PEM_CAP);
    memset(s_key, 0, KEY_PEM_CAP);
    ret = mbedtls_x509write_crt_pem(&crt, (unsigned char *)s_cert, CERT_PEM_CAP,
                                    mbedtls_ctr_drbg_random, &drbg);
    if (ret != 0) goto out;
    ret = mbedtls_pk_write_key_pem(&pk, (unsigned char *)s_key, KEY_PEM_CAP);
    if (ret != 0) goto out;

    nvs_write_str("cert_pem", s_cert);
    nvs_write_str("key_pem", s_key);
    nvs_write_str("hostname", s_hostname);
    ESP_LOGW(TAG, "generated self-signed management certificate (development fallback)");

out:
    if (ret != 0) {
        memset(s_cert, 0, CERT_PEM_CAP);
        memset(s_key, 0, KEY_PEM_CAP);
    }
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return ret == 0 ? ESP_OK : ESP_FAIL;
}

esp_err_t device_identity_init(void)
{
    if (s_ready) return ESP_OK;
    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(s_hostname, sizeof(s_hostname), "yeebox-%02x%02x%02x.local",
             mac[3], mac[4], mac[5]);
    if (!s_cert) s_cert = calloc(1, CERT_PEM_CAP);
    if (!s_key) s_key = calloc(1, KEY_PEM_CAP);
    if (!s_cert || !s_key) {
        device_identity_release_pem();
        ESP_LOGE(TAG, "out of memory allocating management certificate buffers");
        return ESP_ERR_NO_MEM;
    }
    if (nvs_read_str("cert_pem", s_cert, CERT_PEM_CAP) &&
        nvs_read_str("key_pem", s_key, KEY_PEM_CAP)) {
        if (strstr(s_cert, "BEGIN CERTIFICATE") && strstr(s_key, "PRIVATE KEY")) {
            compute_fingerprint(s_cert);
            s_ready = true;
            ESP_LOGI(TAG, "using provisioned management certificate for %s", s_hostname);
            return ESP_OK;
        }
    }
    s_cert[0] = '\0';
    s_key[0] = '\0';
    esp_err_t err = generate_identity();
    if (err != ESP_OK) {
        device_identity_release_pem();
        ESP_LOGE(TAG, "failed to generate management certificate");
        return err;
    }
    compute_fingerprint(s_cert);
    s_ready = true;
    return ESP_OK;
}

const char *device_identity_cert_pem(size_t *len)
{
    if (len) *len = s_cert ? strlen(s_cert) : 0;
    return s_cert;
}

const char *device_identity_key_pem(size_t *len)
{
    if (len) *len = s_key ? strlen(s_key) : 0;
    return s_key;
}

void device_identity_release_pem(void)
{
    if (s_key) {
        memset(s_key, 0, KEY_PEM_CAP);
        free(s_key);
        s_key = NULL;
    }
    if (s_cert) {
        free(s_cert);
        s_cert = NULL;
    }
}

const char *device_identity_hostname(void) { return s_hostname; }
const char *device_identity_fingerprint(void) { return s_fingerprint; }
