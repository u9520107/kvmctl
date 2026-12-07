#include "usb_admin.h"

#include "device_identity.h"
#include "client_auth.h"
#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led_control.h"
#include "transport.h"
#include "hid_protocol.h"
#include "mbedtls/platform_util.h"
#include "sdkconfig.h"
#include "wifi_setup.h"
#include <stdbool.h>
#include <string.h>

#define ADMIN_UART UART_NUM_0
#define ADMIN_MAX_PAYLOAD 4096
#define ADMIN_VERSION_MAJOR 1
#define ADMIN_VERSION_MINOR 0
#define ADMIN_WIFI_SET 0x60
#define ADMIN_STATUS 0x61
#define ADMIN_ENROLL 0x62
#define ADMIN_LIST_CLIENTS 0x63
#define ADMIN_REVOKE_CLIENT 0x64
#define ADMIN_REVOKE_ALL 0x65
#define ADMIN_LED_SET 0x66
#define ADMIN_TRANSPORT_OFFER 0x67
#define ADMIN_TRANSPORT_CLOSE 0x68
#define ADMIN_TRANSPORT_STATUS 0x69
#define ADMIN_WIFI_QUALITY 0x6a
#define ADMIN_TRANSPORT_DIAGNOSTIC 0x6b
#define ADMIN_WIRED_OPEN 0x6c
#define ADMIN_WIRED_CLOSE 0x6d
#define WIRED_FRAME_MAGIC 0x4b564d57u
#define WIRED_MAX_PAYLOAD KVMCTL_HID_MAX_CONTROL
#define WIRED_FRAME_OVERHEAD 10u
#define ADMIN_RX_POLL_MS 20

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} cbor_reader_t;

typedef struct {
    uint64_t version_major;
    uint64_t version_minor;
    uint64_t command;
    uint8_t request_id[16];
    uint8_t ssid[32];
    size_t ssid_len;
    uint8_t passphrase[64];
    size_t passphrase_len;
    bool led_enabled;
    uint8_t led_brightness;
    uint8_t led_rgb[3];
    uint8_t client_spki[CLIENT_AUTH_SPKI_BYTES];
    uint8_t client_fingerprint[CLIENT_AUTH_FINGERPRINT_BYTES];
    uint8_t wired_session_id[16];
    const uint8_t *offer;
    size_t offer_len;
} admin_request_t;

static uint8_t s_request[ADMIN_MAX_PAYLOAD];
static uint8_t s_response[ADMIN_MAX_PAYLOAD];
static uint8_t s_spki[DEVICE_IDENTITY_SPKI_MAX];
static uint8_t s_transport_answer[ADMIN_MAX_PAYLOAD];
static uint8_t s_serial_stream[ADMIN_MAX_PAYLOAD + WIRED_FRAME_OVERHEAD];
static size_t s_serial_stream_len;

void usb_admin_silence_logs(void)
{
    transport_silence_logs();
}

static bool read_head(cbor_reader_t *r, uint8_t *major, uint64_t *value)
{
    if (r->pos >= r->len) return false;
    uint8_t initial = r->data[r->pos++];
    *major = initial >> 5;
    uint8_t ai = initial & 31;
    if (ai <= 23) { *value = ai; return true; }
    size_t n = ai == 24 ? 1 : ai == 25 ? 2 : ai == 26 ? 4 : ai == 27 ? 8 : 0;
    if (n == 0 || n > r->len - r->pos) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) v = (v << 8) | r->data[r->pos++];
    if ((n == 1 && v < 24) || (n == 2 && v <= UINT8_MAX) ||
        (n == 4 && v <= UINT16_MAX) || (n == 8 && v <= UINT32_MAX)) return false;
    *value = v;
    return true;
}

static bool read_uint(cbor_reader_t *r, uint64_t *out)
{
    uint8_t major;
    return read_head(r, &major, out) && major == 0;
}

static bool read_expected_uint(cbor_reader_t *r, uint64_t expected)
{
    uint64_t value;
    return read_uint(r, &value) && value == expected;
}

static bool read_map(cbor_reader_t *r, uint64_t expected)
{
    uint8_t major;
    uint64_t len;
    return read_head(r, &major, &len) && major == 5 && len == expected;
}

static bool read_bytes(cbor_reader_t *r, uint8_t *out, size_t expected)
{
    uint8_t major;
    uint64_t len;
    if (!read_head(r, &major, &len) || major != 2 || len != expected || len > r->len - r->pos) return false;
    memcpy(out, r->data + r->pos, expected);
    r->pos += expected;
    return true;
}

static bool read_bounded_string(cbor_reader_t *r, uint8_t expected_major,
                               uint8_t *out, size_t capacity, size_t *out_len)
{
    uint8_t major;
    uint64_t len;
    if (!read_head(r, &major, &len) || major != expected_major || len == 0 ||
        len > capacity || len > r->len - r->pos) return false;
    memcpy(out, r->data + r->pos, (size_t)len);
    r->pos += (size_t)len;
    *out_len = (size_t)len;
    return true;
}

static bool read_bool(cbor_reader_t *r, bool *out)
{
    uint8_t major;
    uint64_t value;
    if (!read_head(r, &major, &value) || major != 7 || (value != 20 && value != 21)) return false;
    *out = value == 21;
    return true;
}

static bool valid_utf8(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len;) {
        uint32_t code = data[i++];
        if (code < 0x80) continue;
        unsigned extra = code >= 0xc2 && code <= 0xdf ? 1 :
                         code >= 0xe0 && code <= 0xef ? 2 :
                         code >= 0xf0 && code <= 0xf4 ? 3 : 0;
        if (!extra || extra > len - i) return false;
        uint32_t minimum = extra == 1 ? 0x80 : extra == 2 ? 0x800 : 0x10000;
        code &= (1u << (6 - extra)) - 1;
        for (unsigned j = 0; j < extra; ++j) {
            uint8_t byte = data[i++];
            if ((byte & 0xc0) != 0x80) return false;
            code = (code << 6) | (byte & 0x3f);
        }
        if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return false;
    }
    return true;
}

static bool read_text_view(cbor_reader_t *r, const uint8_t **out, size_t *out_len)
{
    uint8_t major;
    uint64_t len;
    if (!read_head(r, &major, &len) || major != 3 || len == 0 ||
        len > 3500 || len > r->len - r->pos ||
        !valid_utf8(r->data + r->pos, (size_t)len) ||
        memchr(r->data + r->pos, 0, (size_t)len)) return false;
    *out = r->data + r->pos;
    *out_len = (size_t)len;
    r->pos += (size_t)len;
    return true;
}

/* Validate structure without imposing this version's command payload schema. */
static bool skip_value(cbor_reader_t *r, unsigned depth)
{
    uint8_t major;
    uint64_t value;
    /* ponytail: cap nesting at 16 for UART task stack; raise with a measured stack budget. */
    if (depth > 16 || !read_head(r, &major, &value)) return false;
    if (major <= 1) return true;
    if (major == 2 || major == 3) {
        if (value > r->len - r->pos ||
            (major == 3 && !valid_utf8(r->data + r->pos, (size_t)value))) return false;
        r->pos += (size_t)value;
        return true;
    }
    if (major == 4 || major == 5) {
        uint64_t previous = 0;
        if (value > r->len - r->pos) return false;
        for (uint64_t i = 0; i < value; ++i) {
            if (major == 5) {
                uint64_t key;
                if (!read_uint(r, &key) || (i && key <= previous)) return false;
                previous = key;
            }
            if (!skip_value(r, depth + 1)) return false;
        }
        return true;
    }
    return major == 7 && (value == 20 || value == 21 || value == 22);
}

typedef enum {
    REQUEST_INVALID,
    REQUEST_UNSUPPORTED_VERSION,
    REQUEST_SUPPORTED,
} request_decode_result_t;

static request_decode_result_t decode_request(const uint8_t *data, size_t len,
                                              admin_request_t *request)
{
    cbor_reader_t r = { .data = data, .len = len };
    uint8_t major;
    uint64_t map_len;
    if (!read_head(&r, &major, &map_len) || major != 5 || map_len != 5 ||
        !read_expected_uint(&r, 0) || !read_uint(&r, &request->version_major) ||
        !read_expected_uint(&r, 1) || !read_uint(&r, &request->version_minor) ||
        !read_expected_uint(&r, 2) || !read_uint(&r, &request->command) ||
        !read_expected_uint(&r, 3) || !read_bytes(&r, request->request_id, sizeof(request->request_id)) ||
        !read_expected_uint(&r, 4)) return REQUEST_INVALID;

    if (request->version_major != ADMIN_VERSION_MAJOR ||
        request->version_minor != ADMIN_VERSION_MINOR) {
        return skip_value(&r, 0) && r.pos == r.len ? REQUEST_UNSUPPORTED_VERSION : REQUEST_INVALID;
    }

    if (request->command == ADMIN_STATUS) {
        return read_map(&r, 0) && r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_ENROLL) {
        return read_map(&r, 1) && read_expected_uint(&r, 0) &&
               read_bytes(&r, request->client_spki, sizeof(request->client_spki)) &&
               r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_LIST_CLIENTS || request->command == ADMIN_REVOKE_ALL) {
        return read_map(&r, 0) && r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_REVOKE_CLIENT) {
        return read_map(&r, 1) && read_expected_uint(&r, 0) &&
               read_bytes(&r, request->client_fingerprint, sizeof(request->client_fingerprint)) &&
               r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_WIFI_SET) {
        return read_map(&r, 2) && read_expected_uint(&r, 0) &&
               read_bounded_string(&r, 3, request->ssid, sizeof(request->ssid), &request->ssid_len) &&
               read_expected_uint(&r, 1) &&
               read_bounded_string(&r, 2, request->passphrase, sizeof(request->passphrase), &request->passphrase_len) &&
               r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_LED_SET) {
        uint64_t brightness;
        return read_map(&r, 3) && read_expected_uint(&r, 0) && read_bool(&r, &request->led_enabled) &&
               read_expected_uint(&r, 1) && read_uint(&r, &brightness) && brightness <= 100 &&
               read_expected_uint(&r, 2) && read_bytes(&r, request->led_rgb, sizeof(request->led_rgb)) &&
               (request->led_brightness = (uint8_t)brightness, true) && r.pos == r.len
            ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_TRANSPORT_OFFER) {
        return read_map(&r, 1) && read_expected_uint(&r, 0) &&
               read_text_view(&r, &request->offer, &request->offer_len) && r.pos == r.len
            ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_TRANSPORT_CLOSE) {
        return read_map(&r, 0) && r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_TRANSPORT_STATUS) {
        return read_map(&r, 0) && r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_TRANSPORT_DIAGNOSTIC) {
        return read_map(&r, 0) && r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_WIRED_OPEN) {
        return read_map(&r, 2) && read_expected_uint(&r, 0) &&
               read_bytes(&r, request->client_fingerprint, sizeof(request->client_fingerprint)) &&
               read_expected_uint(&r, 1) &&
               read_bytes(&r, request->wired_session_id, sizeof(request->wired_session_id)) &&
               r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_WIRED_CLOSE) {
        return read_map(&r, 2) && read_expected_uint(&r, 0) &&
               read_bytes(&r, request->client_fingerprint, sizeof(request->client_fingerprint)) &&
               read_expected_uint(&r, 1) &&
               read_bytes(&r, request->wired_session_id, sizeof(request->wired_session_id)) &&
               r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    if (request->command == ADMIN_WIFI_QUALITY) {
        return read_map(&r, 0) && r.pos == r.len ? REQUEST_SUPPORTED : REQUEST_INVALID;
    }
    return REQUEST_INVALID;
}

static bool put_head(uint8_t *out, size_t cap, size_t *pos, uint8_t major, uint64_t value)
{
    if (*pos > cap) return false;
    size_t n = value < 24 ? 1 : value <= UINT8_MAX ? 2 : value <= UINT16_MAX ? 3 : value <= UINT32_MAX ? 5 : 9;
    if (n > cap - *pos) return false;
    if (n == 1) { out[(*pos)++] = (major << 5) | (uint8_t)value; return true; }
    uint8_t ai = n == 2 ? 24 : n == 3 ? 25 : n == 5 ? 26 : 27;
    out[(*pos)++] = (major << 5) | ai;
    for (size_t i = n - 1; i > 0; --i) out[(*pos)++] = (uint8_t)(value >> ((i - 1) * 8));
    return true;
}

static bool put_uint(uint8_t *out, size_t cap, size_t *pos, uint64_t value)
{
    return put_head(out, cap, pos, 0, value);
}

static bool put_bytes(uint8_t *out, size_t cap, size_t *pos, const uint8_t *bytes, size_t len)
{
    if (!put_head(out, cap, pos, 2, len) || len > cap - *pos) return false;
    memcpy(out + *pos, bytes, len);
    *pos += len;
    return true;
}

static bool put_text(uint8_t *out, size_t cap, size_t *pos, const char *text)
{
    size_t len = strlen(text);
    if (!put_head(out, cap, pos, 3, len) || len > cap - *pos) return false;
    memcpy(out + *pos, text, len);
    *pos += len;
    return true;
}

static bool put_bool(uint8_t *out, size_t cap, size_t *pos, bool value)
{
    if (*pos >= cap) return false;
    out[(*pos)++] = value ? 0xf5 : 0xf4;
    return true;
}

static size_t begin_response(const admin_request_t *request, uint64_t code, bool result, size_t *pos)
{
    *pos = 0;
    if (!put_head(s_response, sizeof(s_response), pos, 5, result ? 6 : 5) ||
        !put_uint(s_response, sizeof(s_response), pos, 0) || !put_uint(s_response, sizeof(s_response), pos, request->version_major) ||
        !put_uint(s_response, sizeof(s_response), pos, 1) || !put_uint(s_response, sizeof(s_response), pos, request->version_minor) ||
        !put_uint(s_response, sizeof(s_response), pos, 2) || !put_uint(s_response, sizeof(s_response), pos, request->command) ||
        !put_uint(s_response, sizeof(s_response), pos, 3) || !put_bytes(s_response, sizeof(s_response), pos, request->request_id, 16) ||
        !put_uint(s_response, sizeof(s_response), pos, 4) || !put_uint(s_response, sizeof(s_response), pos, code)) return 0;
    if (result && !put_uint(s_response, sizeof(s_response), pos, 5)) return 0;
    return *pos;
}

static size_t encode_empty_result(const admin_request_t *request)
{
    size_t pos;
    if (!begin_response(request, 0, true, &pos) || !put_head(s_response, sizeof(s_response), &pos, 5, 0)) return 0;
    return pos;
}

static size_t encode_transport_status_response(const admin_request_t *request)
{
    size_t pos;
    transport_metrics_t metrics;
    transport_get_metrics(&metrics);
    if (!begin_response(request, 0, true, &pos) ||
        !put_head(s_response, sizeof(s_response), &pos, 5, 34) ||
        !put_uint(s_response, sizeof(s_response), &pos, 0) || !put_uint(s_response, sizeof(s_response), &pos, metrics.state) ||
        !put_uint(s_response, sizeof(s_response), &pos, 1) || !put_uint(s_response, sizeof(s_response), &pos, metrics.internal_free_start) ||
        !put_uint(s_response, sizeof(s_response), &pos, 2) || !put_uint(s_response, sizeof(s_response), &pos, metrics.internal_free_min) ||
        !put_uint(s_response, sizeof(s_response), &pos, 3) || !put_uint(s_response, sizeof(s_response), &pos, metrics.internal_free_end) ||
        !put_uint(s_response, sizeof(s_response), &pos, 4) || !put_uint(s_response, sizeof(s_response), &pos, metrics.psram_free_start) ||
        !put_uint(s_response, sizeof(s_response), &pos, 5) || !put_uint(s_response, sizeof(s_response), &pos, metrics.psram_free_min) ||
        !put_uint(s_response, sizeof(s_response), &pos, 6) || !put_uint(s_response, sizeof(s_response), &pos, metrics.psram_free_end) ||
        !put_uint(s_response, sizeof(s_response), &pos, 7) || !put_uint(s_response, sizeof(s_response), &pos, metrics.channel_opens) ||
        !put_uint(s_response, sizeof(s_response), &pos, 8) || !put_uint(s_response, sizeof(s_response), &pos, metrics.application_bytes_received) ||
        !put_uint(s_response, sizeof(s_response), &pos, 9) || !put_uint(s_response, sizeof(s_response), &pos, metrics.peer_task_cpu_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 10) || !put_text(s_response, sizeof(s_response), &pos, metrics.tls_diagnostic) ||
        !put_uint(s_response, sizeof(s_response), &pos, 11) || !put_uint(s_response, sizeof(s_response), &pos, metrics.tls_rate_limited) ||
        !put_uint(s_response, sizeof(s_response), &pos, 12) || !put_uint(s_response, sizeof(s_response), &pos, metrics.board_timestamp_ms) ||
        !put_uint(s_response, sizeof(s_response), &pos, 13) || !put_uint(s_response, sizeof(s_response), &pos, metrics.lease_epoch) ||
        !put_uint(s_response, sizeof(s_response), &pos, 14) || !put_uint(s_response, sizeof(s_response), &pos, metrics.last_event_sequence) ||
        !put_uint(s_response, sizeof(s_response), &pos, 15) || !put_uint(s_response, sizeof(s_response), &pos, metrics.response_queue_depth) ||
        !put_uint(s_response, sizeof(s_response), &pos, 16) || !put_uint(s_response, sizeof(s_response), &pos, metrics.scripted_events) ||
        !put_uint(s_response, sizeof(s_response), &pos, 17) || !put_uint(s_response, sizeof(s_response), &pos, metrics.scripted_rejections) ||
        !put_uint(s_response, sizeof(s_response), &pos, 18) || !put_uint(s_response, sizeof(s_response), &pos, metrics.scripted_drops) ||
        !put_uint(s_response, sizeof(s_response), &pos, 19) || !put_uint(s_response, sizeof(s_response), &pos, metrics.scripted_reorders) ||
        !put_uint(s_response, sizeof(s_response), &pos, 20) || !put_uint(s_response, sizeof(s_response), &pos, metrics.normalized_keys) ||
        !put_uint(s_response, sizeof(s_response), &pos, 21) || !put_uint(s_response, sizeof(s_response), &pos, metrics.normalized_buttons)) return 0;
    if (!put_uint(s_response, sizeof(s_response), &pos, 22) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.hid_reports) ||
        !put_uint(s_response, sizeof(s_response), &pos, 23) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.total_soc_cpu_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 24) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.event_processing_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 25) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.response_queue_residence_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 26) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.mini_motion_events) ||
        !put_uint(s_response, sizeof(s_response), &pos, 27) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.mini_motion_interval_min_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 28) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.mini_motion_interval_max_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 29) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.mini_callback_max_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 30) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.mini_lease_lock_wait_max_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 31) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.mini_lease_lock_hold_max_us) ||
        !put_uint(s_response, sizeof(s_response), &pos, 32) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.hid_fifo_high_water) ||
        !put_uint(s_response, sizeof(s_response), &pos, 33) ||
        !put_uint(s_response, sizeof(s_response), &pos, metrics.hid_fifo_overflows)) return 0;
    return pos;
}

static size_t encode_transport_diagnostic_response(const admin_request_t *request)
{
    char diagnostic[TRANSPORT_LEASE_DIAGNOSTIC_CAPACITY];
    size_t pos;
    transport_get_lease_diagnostic(diagnostic, sizeof(diagnostic));
    if (!begin_response(request, 0, true, &pos) ||
        !put_head(s_response, sizeof(s_response), &pos, 5, 1) ||
        !put_uint(s_response, sizeof(s_response), &pos, 0) ||
        !put_text(s_response, sizeof(s_response), &pos, diagnostic)) return 0;
    return pos;
}

static size_t encode_error(const admin_request_t *request, uint64_t code);

static size_t encode_wifi_quality_response(const admin_request_t *request)
{
    wifi_quality_metrics_t metrics;
    size_t pos;
    esp_err_t err = wifi_setup_quality(&metrics);
    if (err != ESP_OK) return encode_error(request, err == ESP_ERR_INVALID_STATE ? 3 : 6);
    if (!begin_response(request, 0, true, &pos) ||
        !put_head(s_response, sizeof(s_response), &pos, 5, 11) ||
        !put_uint(s_response, sizeof(s_response), &pos, 0) || !put_uint(s_response, sizeof(s_response), &pos, metrics.rssi_offset) ||
        !put_uint(s_response, sizeof(s_response), &pos, 1) || !put_uint(s_response, sizeof(s_response), &pos, metrics.channel) ||
        !put_uint(s_response, sizeof(s_response), &pos, 2) || !put_uint(s_response, sizeof(s_response), &pos, metrics.reconnect_count) ||
        !put_uint(s_response, sizeof(s_response), &pos, 3) || !put_uint(s_response, sizeof(s_response), &pos, metrics.disconnect_count) ||
        !put_uint(s_response, sizeof(s_response), &pos, 4) || !put_uint(s_response, sizeof(s_response), &pos, metrics.last_disconnect_reason) ||
        !put_uint(s_response, sizeof(s_response), &pos, 5) || !put_bytes(s_response, sizeof(s_response), &pos, metrics.ping_target, sizeof(metrics.ping_target)) ||
        !put_uint(s_response, sizeof(s_response), &pos, 6) || !put_uint(s_response, sizeof(s_response), &pos, metrics.ping_sent) ||
        !put_uint(s_response, sizeof(s_response), &pos, 7) || !put_uint(s_response, sizeof(s_response), &pos, metrics.ping_received) ||
        !put_uint(s_response, sizeof(s_response), &pos, 8) || !put_uint(s_response, sizeof(s_response), &pos, metrics.ping_min_ms) ||
        !put_uint(s_response, sizeof(s_response), &pos, 9) || !put_uint(s_response, sizeof(s_response), &pos, metrics.ping_avg_ms) ||
        !put_uint(s_response, sizeof(s_response), &pos, 10) || !put_uint(s_response, sizeof(s_response), &pos, metrics.ping_max_ms)) return 0;
    return pos;
}

static size_t encode_text_result(const admin_request_t *request, const uint8_t *text, size_t len)
{
    size_t pos;
    if (!begin_response(request, 0, true, &pos) ||
        !put_head(s_response, sizeof(s_response), &pos, 3, len) ||
        len > sizeof(s_response) - pos) return 0;
    memcpy(s_response + pos, text, len);
    return pos + len;
}

static size_t encode_error(const admin_request_t *request, uint64_t code);

static size_t encode_client_fingerprint(const admin_request_t *request, const uint8_t fingerprint[32])
{
    size_t pos;
    if (!begin_response(request, 0, true, &pos) ||
        !put_bytes(s_response, sizeof(s_response), &pos, fingerprint, 32)) return 0;
    return pos;
}

static size_t encode_client_list(const admin_request_t *request)
{
    uint8_t fingerprints[CLIENT_AUTH_MAX_CLIENTS][CLIENT_AUTH_FINGERPRINT_BYTES];
    size_t count = 0, pos;
    if (client_auth_list(fingerprints, &count) != ESP_OK) return encode_error(request, 6);
    if (!begin_response(request, 0, true, &pos) ||
        !put_head(s_response, sizeof(s_response), &pos, 4, count)) return 0;
    for (size_t i = 0; i < count; ++i) {
        if (!put_bytes(s_response, sizeof(s_response), &pos, fingerprints[i], sizeof(fingerprints[i]))) {
            mbedtls_platform_zeroize(fingerprints, sizeof(fingerprints));
            return 0;
        }
    }
    mbedtls_platform_zeroize(fingerprints, sizeof(fingerprints));
    return pos;
}

static size_t encode_error(const admin_request_t *request, uint64_t code)
{
    size_t pos;
    return begin_response(request, code, false, &pos) ? pos : 0;
}

static size_t encode_status_response(const admin_request_t *request)
{
    uint8_t fingerprint[32], tls_hash[32];
    uint8_t led_brightness, led_rgb[3];
    bool led_supported, led_enabled;
    size_t spki_len = 0, pos;
    if (device_identity_status(fingerprint, tls_hash, s_spki, &spki_len) != ESP_OK ||
        led_control_get_preferences(&led_supported, &led_enabled, &led_brightness, led_rgb) != ESP_OK ||
        !begin_response(request, 0, true, &pos) || !put_head(s_response, sizeof(s_response), &pos, 5, 6) ||
        !put_uint(s_response, sizeof(s_response), &pos, 0) || !put_bytes(s_response, sizeof(s_response), &pos, fingerprint, 32) ||
        !put_uint(s_response, sizeof(s_response), &pos, 1) || !put_bytes(s_response, sizeof(s_response), &pos, tls_hash, 32) ||
        !put_uint(s_response, sizeof(s_response), &pos, 2) || !put_uint(s_response, sizeof(s_response), &pos, wifi_setup_state()) ||
        !put_uint(s_response, sizeof(s_response), &pos, 3) ||
        !put_text(s_response, sizeof(s_response), &pos, esp_app_get_description()->version) ||
        !put_uint(s_response, sizeof(s_response), &pos, 4) || !put_bytes(s_response, sizeof(s_response), &pos, s_spki, spki_len) ||
        !put_uint(s_response, sizeof(s_response), &pos, 5) || !put_head(s_response, sizeof(s_response), &pos, 5, 4) ||
        !put_uint(s_response, sizeof(s_response), &pos, 0) || !put_bool(s_response, sizeof(s_response), &pos, led_supported) ||
        !put_uint(s_response, sizeof(s_response), &pos, 1) || !put_bool(s_response, sizeof(s_response), &pos, led_enabled) ||
        !put_uint(s_response, sizeof(s_response), &pos, 2) || !put_uint(s_response, sizeof(s_response), &pos, led_brightness) ||
        !put_uint(s_response, sizeof(s_response), &pos, 3) || !put_bytes(s_response, sizeof(s_response), &pos, led_rgb, sizeof(led_rgb))) return 0;
    return pos;
}

static size_t dispatch_request(admin_request_t *request)
{
    if (request->command == ADMIN_STATUS) return encode_status_response(request);
    if (request->command == ADMIN_ENROLL) {
        esp_err_t err = client_auth_enroll(request->client_spki, sizeof(request->client_spki),
                                           request->client_fingerprint);
        size_t len = err == ESP_OK ? encode_client_fingerprint(request, request->client_fingerprint) : 0;
        mbedtls_platform_zeroize(request->client_spki, sizeof(request->client_spki));
        mbedtls_platform_zeroize(request->client_fingerprint, sizeof(request->client_fingerprint));
        if (len != 0) return len;
        return encode_error(request, err == ESP_ERR_INVALID_STATE ? 3 :
                            err == ESP_ERR_NO_MEM ? 5 : err == ESP_ERR_INVALID_ARG ? 1 : 6);
    }
    if (request->command == ADMIN_LIST_CLIENTS) return encode_client_list(request);
    if (request->command == ADMIN_REVOKE_CLIENT) {
        esp_err_t err = client_auth_revoke(request->client_fingerprint);
        mbedtls_platform_zeroize(request->client_fingerprint, sizeof(request->client_fingerprint));
        return err == ESP_OK ? encode_empty_result(request) :
               encode_error(request, err == ESP_ERR_NOT_FOUND ? 2 : 6);
    }
    if (request->command == ADMIN_REVOKE_ALL) {
        esp_err_t err = client_auth_revoke_all();
        return err == ESP_OK ? encode_empty_result(request) : encode_error(request, 6);
    }
    if (request->command == ADMIN_WIFI_SET) {
        esp_err_t err = wifi_setup_provision(request->ssid, request->ssid_len,
                                             request->passphrase, request->passphrase_len);
        mbedtls_platform_zeroize(request->passphrase, sizeof(request->passphrase));
        return err == ESP_OK ? encode_empty_result(request) : encode_error(request, err == ESP_ERR_INVALID_ARG ? 1 : 6);
    }
    if (request->command == ADMIN_LED_SET) {
        esp_err_t err = led_control_set(request->led_enabled, request->led_brightness, request->led_rgb);
        if (err == ESP_OK) return encode_empty_result(request);
        return encode_error(request, err == ESP_ERR_NOT_SUPPORTED ? 7 : err == ESP_ERR_INVALID_ARG ? 1 : 6);
    }
    if (request->command == ADMIN_TRANSPORT_OFFER) {
        size_t answer_len = 0;
        esp_err_t err = transport_offer(request->offer, request->offer_len,
                                        s_transport_answer, sizeof(s_transport_answer) - 64,
                                        &answer_len);
        if (err == ESP_OK) return encode_text_result(request, s_transport_answer, answer_len);
        uint64_t code = err == ESP_ERR_INVALID_ARG ? 1 : err == ESP_ERR_INVALID_STATE ? 3 : 6;
        return encode_error(request, code);
    }
    if (request->command == ADMIN_TRANSPORT_CLOSE) {
        esp_err_t err = transport_close();
        return err == ESP_OK ? encode_empty_result(request) : encode_error(request, 6);
    }
    if (request->command == ADMIN_TRANSPORT_STATUS) return encode_transport_status_response(request);
    if (request->command == ADMIN_TRANSPORT_DIAGNOSTIC) return encode_transport_diagnostic_response(request);
    if (request->command == ADMIN_WIRED_OPEN) {
        esp_err_t err = transport_wired_open_for_client(request->client_fingerprint,
                                                        request->wired_session_id);
        mbedtls_platform_zeroize(request->client_fingerprint, sizeof(request->client_fingerprint));
        return err == ESP_OK ? encode_empty_result(request) : encode_error(request, 3);
    }
    if (request->command == ADMIN_WIRED_CLOSE) {
        esp_err_t err = transport_wired_close_for_client(request->client_fingerprint,
                                                         request->wired_session_id);
        mbedtls_platform_zeroize(request->client_fingerprint, sizeof(request->client_fingerprint));
        return err == ESP_OK ? encode_empty_result(request) : encode_error(request, 6);
    }
    if (request->command == ADMIN_WIFI_QUALITY) return encode_wifi_quality_response(request);
    return encode_error(request, 7);
}

static bool write_frame(const uint8_t *payload, size_t len)
{
    uint8_t prefix[4] = { (uint8_t)(len >> 24), (uint8_t)(len >> 16), (uint8_t)(len >> 8), (uint8_t)len };
    return uart_write_bytes(ADMIN_UART, prefix, sizeof(prefix)) == sizeof(prefix) &&
           uart_write_bytes(ADMIN_UART, payload, len) == (int)len &&
           uart_wait_tx_done(ADMIN_UART, pdMS_TO_TICKS(1000)) == ESP_OK;
}

static uint32_t wired_checksum(const uint8_t *data, size_t len)
{
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; ++i) hash = (hash ^ data[i]) * 16777619u;
    return hash;
}

static bool write_wired_frame(const uint8_t *payload, size_t len)
{
    if (!payload || len == 0 || len > WIRED_MAX_PAYLOAD) return false;
    uint8_t frame[WIRED_MAX_PAYLOAD + WIRED_FRAME_OVERHEAD];
    frame[0] = (uint8_t)(WIRED_FRAME_MAGIC >> 24);
    frame[1] = (uint8_t)(WIRED_FRAME_MAGIC >> 16);
    frame[2] = (uint8_t)(WIRED_FRAME_MAGIC >> 8);
    frame[3] = (uint8_t)WIRED_FRAME_MAGIC;
    frame[4] = (uint8_t)(len >> 8);
    frame[5] = (uint8_t)len;
    memcpy(frame + 6, payload, len);
    uint32_t checksum = wired_checksum(payload, len);
    frame[6 + len] = (uint8_t)(checksum >> 24);
    frame[7 + len] = (uint8_t)(checksum >> 16);
    frame[8 + len] = (uint8_t)(checksum >> 8);
    frame[9 + len] = (uint8_t)checksum;
    return uart_write_bytes(ADMIN_UART, frame, len + WIRED_FRAME_OVERHEAD) ==
               (int)(len + WIRED_FRAME_OVERHEAD) &&
           uart_wait_tx_done(ADMIN_UART, pdMS_TO_TICKS(1000)) == ESP_OK;
}

static bool service_wired_responses(void)
{
    uint8_t wired_response[KVMCTL_HID_MAX_CONTROL];
    size_t wired_response_len;
    while (transport_wired_pop_response(wired_response, sizeof(wired_response),
                                         &wired_response_len)) {
        if (!write_wired_frame(wired_response, wired_response_len)) {
            transport_wired_abort();
            return false;
        }
    }
    return true;
}

static void discard_serial_prefix(size_t count)
{
    if (count >= s_serial_stream_len) {
        s_serial_stream_len = 0;
        return;
    }
    memmove(s_serial_stream, s_serial_stream + count, s_serial_stream_len - count);
    s_serial_stream_len -= count;
}

static bool read_serial_frame(uint8_t *out, size_t capacity, size_t *length, bool *wired)
{
    for (;;) {
        if (s_serial_stream_len >= 4 &&
            s_serial_stream[0] == (uint8_t)(WIRED_FRAME_MAGIC >> 24) &&
            s_serial_stream[1] == (uint8_t)(WIRED_FRAME_MAGIC >> 16) &&
            s_serial_stream[2] == (uint8_t)(WIRED_FRAME_MAGIC >> 8) &&
            s_serial_stream[3] == (uint8_t)WIRED_FRAME_MAGIC) {
            if (s_serial_stream_len < WIRED_FRAME_OVERHEAD) goto read_more;
            size_t frame_len = ((size_t)s_serial_stream[4] << 8) | s_serial_stream[5];
            if (frame_len == 0 || frame_len > WIRED_MAX_PAYLOAD) {
                discard_serial_prefix(1);
                continue;
            }
            size_t total = frame_len + WIRED_FRAME_OVERHEAD;
            if (s_serial_stream_len < total) goto read_more;
            uint32_t expected = wired_checksum(s_serial_stream + 6, frame_len);
            uint32_t received = ((uint32_t)s_serial_stream[6 + frame_len] << 24) |
                                ((uint32_t)s_serial_stream[7 + frame_len] << 16) |
                                ((uint32_t)s_serial_stream[8 + frame_len] << 8) |
                                s_serial_stream[9 + frame_len];
            if (expected != received) {
                discard_serial_prefix(1);
                continue;
            }
            memcpy(out, s_serial_stream + 6, frame_len);
            discard_serial_prefix(total);
            *length = frame_len;
            *wired = true;
            return true;
        }
        if (s_serial_stream_len >= 4) {
            size_t frame_len = ((size_t)s_serial_stream[0] << 24) |
                               ((size_t)s_serial_stream[1] << 16) |
                               ((size_t)s_serial_stream[2] << 8) |
                               s_serial_stream[3];
            if (frame_len == 0 || frame_len > capacity) {
                discard_serial_prefix(1);
                continue;
            }
            if (s_serial_stream_len >= frame_len + 4) {
                memcpy(out, s_serial_stream + 4, frame_len);
                discard_serial_prefix(frame_len + 4);
                *length = frame_len;
                *wired = false;
                return true;
            }
        }
read_more:
        if (s_serial_stream_len == sizeof(s_serial_stream)) {
            discard_serial_prefix(1);
            continue;
        }
        int read = uart_read_bytes(ADMIN_UART, s_serial_stream + s_serial_stream_len,
                                   sizeof(s_serial_stream) - s_serial_stream_len,
                                   pdMS_TO_TICKS(ADMIN_RX_POLL_MS));
        if (read <= 0) return false;
        s_serial_stream_len += (size_t)read;
    }
}

static void admin_task(void *arg)
{
    (void)arg;
    for (;;) {
        size_t len = 0;
        bool wired_frame = false;
        admin_request_t request = {0};
        if (read_serial_frame(s_request, sizeof(s_request), &len, &wired_frame)) {
            request_decode_result_t decoded = decode_request(s_request, len, &request);
            if (!wired_frame && decoded != REQUEST_INVALID) {
                size_t response_len = decoded == REQUEST_UNSUPPORTED_VERSION
                    ? encode_error(&request, 4)
                    : dispatch_request(&request);
                if (response_len != 0) write_frame(s_response, response_len);
            } else if (transport_wired_active()) {
                if (!transport_wired_receive(s_request, len)) {
                    transport_wired_abort();
                }
            }
            mbedtls_platform_zeroize(request.passphrase, sizeof(request.passphrase));
            mbedtls_platform_zeroize(s_request, len);
        }
        (void)service_wired_responses();
    }
}

esp_err_t usb_admin_start(void)
{
    esp_err_t err = uart_driver_install(ADMIN_UART, 4096, 4096, 0, NULL, 0);
    if (err != ESP_OK) return err;
    err = uart_set_baudrate(ADMIN_UART, CONFIG_KVMCTL_USB_UART_BAUD);
    if (err != ESP_OK) {
        uart_driver_delete(ADMIN_UART);
        return err;
    }
    usb_admin_silence_logs();
    if (xTaskCreate(admin_task, "usb_admin", 6144, NULL, 5, NULL) != pdPASS) {
        uart_driver_delete(ADMIN_UART);
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
