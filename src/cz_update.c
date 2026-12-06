/*
 * Firmware updates over Connectivitizer (cz_update.h): the service "update", a web server that only
 * this device itself can reach, and the trial of a new firmware.
 *
 * The page (cz_update_page.h) sends the firmware in pieces of about 31 KB:
 *
 *   GET  /state                          what runs, what fits, how far an update is
 *   POST /update/begin?size=<bytes>      makes room in the free app slot
 *   POST /update/piece  X-Offset: <n>    the bytes from <n> on; a piece that does not follow is refused (409)
 *   POST /update/finish                  checks the whole image, starts it after the answer
 *   POST /update/abort                   gives up an update halfway
 *   POST /update/rollback                starts the firmware in the other slot again
 */
#include "cz_update.h"

#if defined(ESP_PLATFORM)

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "sdkconfig.h"

#include "cz_update_page.h"

static struct {
    httpd_handle_t server;
    cz_agent *agent;
    const char *version;
    cz_log_fn log;
    void *log_user;
    bool on_trial;        /* this firmware is new and has not been online yet */
    bool previous;        /* the other slot holds a firmware to go back to */
    bool receiving;
    esp_ota_handle_t handle;
    const esp_partition_t *target;
    size_t size;
    size_t received;
    char error[96];       /* why the last update stopped, for the page */
    esp_timer_handle_t restart;
    TaskHandle_t watcher;
} u;

static uint8_t piece_buffer[1436];

static void update_log(const char *format, ...)
{
    if (u.log == NULL) {
        return;
    }
    char line[160];
    va_list args;
    va_start(args, format);
    vsnprintf(line, sizeof line, format, args);
    va_end(args);
    u.log(line, u.log_user);
}

bool cz_update_add(cz_config *config, const char *version)
{
    for (int i = 0; i < CZ_MAX_SERVICES; i++) {
        if (config->services[i].name != NULL && strcmp(config->services[i].name, CZ_UPDATE_SERVICE) == 0) {
            return true;
        }
    }
    for (int i = 0; i < CZ_MAX_SERVICES; i++) {
        if (config->services[i].name == NULL) {
            config->services[i].name = CZ_UPDATE_SERVICE;
            config->services[i].host = NULL;
            config->services[i].port = CZ_UPDATE_PORT;
            config->services[i].protocol = "http";
            if (config->app_version == NULL && version != NULL) {
                config->app_version = version;
            }
            u.version = config->app_version != NULL ? config->app_version : CZ_VERSION;
            u.log = config->log;
            u.log_user = config->log_user;
            return true;
        }
    }
    return false;
}

/* Only connections from this device itself: Connectivitizer's sessions. Not the local network. */
static bool from_this_device(httpd_req_t *req)
{
    struct sockaddr_storage address;
    socklen_t length = sizeof address;
    if (getpeername(httpd_req_to_sockfd(req), (struct sockaddr *)&address, &length) != 0) {
        return false;
    }
    if (address.ss_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)&address;
        return (ntohl(v4->sin_addr.s_addr) >> 24) == 127;
    }
#if LWIP_IPV6
    if (address.ss_family == AF_INET6) {
        const uint8_t *b = (const uint8_t *)&((const struct sockaddr_in6 *)&address)->sin6_addr;
        static const uint8_t loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        return memcmp(b, loopback, 16) == 0 || (memcmp(b, mapped, 12) == 0 && b[12] == 127);
    }
#endif
    return false;
}

/* A JSON string without the characters that would end it. */
static void append_text(char *out, size_t size, const char *text)
{
    size_t length = strlen(out);
    for (; *text != '\0' && length + 1 < size; text++) {
        if (*text != '"' && *text != '\\' && (unsigned char)*text >= 0x20) {
            out[length++] = *text;
        }
    }
    out[length] = '\0';
}

static esp_err_t send_state(httpd_req_t *req, const char *status)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    char json[512] = "{\"version\":\"";
    append_text(json, sizeof json, u.version);
    size_t length = strlen(json);
    length += snprintf(json + length, sizeof json - length,
                       "\",\"chipId\":%d,\"running\":\"%s\",\"trial\":%s,\"canRollBack\":%s,\"slotBytes\":%u,"
                       "\"rollbackProtected\":%s,\"freeHeap\":%u,\"uptime\":%u,"
                       "\"update\":{\"receiving\":%s,\"received\":%u,\"size\":%u,\"error\":\"",
                       CONFIG_IDF_FIRMWARE_CHIP_ID, running != NULL ? running->label : "", u.on_trial ? "true" : "false",
                       u.previous ? "true" : "false", next != NULL ? (unsigned)next->size : 0u,
#if defined(CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE)
                       "true",
#else
                       "false",
#endif
                       (unsigned)esp_get_free_heap_size(), (unsigned)(esp_timer_get_time() / 1000000),
                       u.receiving ? "true" : "false", (unsigned)u.received, (unsigned)u.size);
    if (length < sizeof json) {
        append_text(json, sizeof json, u.error);
        strlcat(json, "\"}", sizeof json);
        if (status != NULL) {
            /* the error once more at the top, where the page looks for it after a refusal */
            strlcat(json, ",\"error\":\"", sizeof json);
            append_text(json, sizeof json, u.error);
            strlcat(json, "\"", sizeof json);
        }
        strlcat(json, "}", sizeof json);
    }
    httpd_resp_set_status(req, status != NULL ? status : "200 OK");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, json);
}

static esp_err_t fail(httpd_req_t *req, const char *status, const char *why)
{
    snprintf(u.error, sizeof u.error, "%s", why);
    update_log("update: %s", why);
    return send_state(req, status);
}

static void stop_receiving(void)
{
    if (u.receiving) {
        esp_ota_abort(u.handle);
        u.receiving = false;
    }
}

static void restart_now(void *argument)
{
    esp_restart();
}

static void restart_soon(void)
{
    /* time for the answer to reach the app */
    if (u.restart == NULL) {
        const esp_timer_create_args_t timer = {.callback = restart_now, .name = "cz_update"};
        esp_timer_create(&timer, &u.restart);
    }
    if (u.restart != NULL) {
        esp_timer_start_once(u.restart, 1500 * 1000);
    }
}

#define LOCAL_ONLY(req)                                                                         \
    do {                                                                                        \
        if (!from_this_device(req)) {                                                           \
            httpd_resp_set_status(req, "403 Forbidden");                                       \
            return httpd_resp_sendstr(req, "Only through Connectivitizer.");                    \
        }                                                                                       \
    } while (0)

static esp_err_t get_manifest(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, CZ_UPDATE_MANIFEST);
}

static esp_err_t get_page(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, CZ_UPDATE_PAGE, sizeof CZ_UPDATE_PAGE - 1);
}

static esp_err_t get_state(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    return send_state(req, NULL);
}

static esp_err_t post_begin(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    stop_receiving(); /* a new start replaces an update that was left halfway */
    u.error[0] = '\0';
    u.received = 0;
    u.size = 0;
    char query[48] = "";
    char value[16] = "";
    httpd_req_get_url_query_str(req, query, sizeof query);
    httpd_query_key_value(query, "size", value, sizeof value);
    size_t size = (size_t)strtoul(value, NULL, 10);
    u.target = esp_ota_get_next_update_partition(NULL);
    if (u.target == NULL) {
        return fail(req, "409 Conflict", "This device has no second app slot: use a partition table with two (OTA).");
    }
    if (size == 0) {
        return fail(req, "400 Bad Request", "The size of the firmware is missing.");
    }
    if (size > u.target->size) {
        return fail(req, "400 Bad Request", "The firmware is larger than the free app slot.");
    }
    u.previous = false; /* the free slot is overwritten from here on */
    esp_err_t result = esp_ota_begin(u.target, OTA_WITH_SEQUENTIAL_WRITES, &u.handle);
    if (result != ESP_OK) {
        return fail(req, "500 Internal Server Error", esp_err_to_name(result));
    }
    u.receiving = true;
    u.size = size;
    update_log("update: receiving %u bytes for %s", (unsigned)size, u.target->label);
    return send_state(req, NULL);
}

static esp_err_t post_piece(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    char header[16] = "";
    httpd_req_get_hdr_value_str(req, "X-Offset", header, sizeof header);
    if (!u.receiving) {
        return fail(req, "409 Conflict", u.error[0] != '\0' ? u.error : "No update is underway.");
    }
    if (header[0] == '\0' || strtoul(header, NULL, 10) != u.received) {
        /* not an error of the update: the page asks for /state and goes on from "received" */
        return send_state(req, "409 Conflict");
    }
    if (u.received + req->content_len > u.size) {
        stop_receiving();
        return fail(req, "400 Bad Request", "More bytes than the firmware has.");
    }
    size_t remaining = req->content_len;
    int timeouts = 0;
    while (remaining > 0) {
        int got = httpd_req_recv(req, (char *)piece_buffer, remaining < sizeof piece_buffer ? remaining : sizeof piece_buffer);
        if (got == HTTPD_SOCK_ERR_TIMEOUT && ++timeouts < 3) {
            continue;
        }
        if (got <= 0) {
            /* the piece was cut off: the page asks for /state and goes on from "received" */
            return ESP_FAIL;
        }
        esp_err_t result = esp_ota_write(u.handle, piece_buffer, got);
        if (result != ESP_OK) {
            stop_receiving();
            return fail(req, "500 Internal Server Error", esp_err_to_name(result));
        }
        u.received += got;
        remaining -= got;
    }
    return send_state(req, NULL);
}

static esp_err_t post_finish(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    if (!u.receiving) {
        return fail(req, "409 Conflict", "No update is underway.");
    }
    if (u.received != u.size) {
        return fail(req, "409 Conflict", "The firmware is not complete yet.");
    }
    u.receiving = false;
    esp_err_t result = esp_ota_end(u.handle);
    if (result == ESP_ERR_OTA_VALIDATE_FAILED) {
        return fail(req, "400 Bad Request", "The firmware is damaged or built for another chip.");
    }
    if (result == ESP_OK) {
        result = esp_ota_set_boot_partition(u.target);
    }
    if (result != ESP_OK) {
        return fail(req, "500 Internal Server Error", esp_err_to_name(result));
    }
    update_log("update: installed in %s, restarting", u.target->label);
    send_state(req, NULL);
    restart_soon();
    return ESP_OK;
}

static esp_err_t post_abort(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    stop_receiving();
    u.error[0] = '\0';
    return send_state(req, NULL);
}

static esp_err_t post_rollback(httpd_req_t *req)
{
    LOCAL_ONLY(req);
    if (!u.previous || u.receiving) {
        return fail(req, "409 Conflict", "There is no previous firmware.");
    }
    esp_err_t result = esp_ota_set_boot_partition(esp_ota_get_next_update_partition(NULL));
    if (result != ESP_OK) {
        return fail(req, "500 Internal Server Error", esp_err_to_name(result));
    }
    update_log("update: going back to the previous firmware, restarting");
    send_state(req, NULL);
    restart_soon();
    return ESP_OK;
}

/* Checks the whole image in the other slot (for this chip, complete, not damaged, not rejected). */
static bool previous_firmware_there(void)
{
    const esp_partition_t *other = esp_ota_get_next_update_partition(NULL);
    if (other == NULL || other == esp_ota_get_last_invalid_partition()) {
        return false;
    }
    esp_partition_pos_t position = {.offset = other->address, .size = other->size};
    esp_image_metadata_t metadata;
    return esp_image_verify(ESP_IMAGE_VERIFY_SILENT, &position, &metadata) == ESP_OK;
}

/* A new firmware proves itself by getting online; until then the old one is kept. */
static void watch_trial(void *argument)
{
    while (u.on_trial) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        cz_agent *agent = u.agent;
        cz_status status = {0};
        if (agent != NULL) {
            cz_agent_get_status(agent, &status);
        }
        if (status.state == CZ_STATE_ONLINE) {
            esp_ota_mark_app_valid_cancel_rollback();
            u.on_trial = false;
            update_log("update: online, firmware %s is kept", u.version);
        } else if (esp_timer_get_time() / 1000000 > CZ_UPDATE_TRIAL_SECONDS) {
            update_log("update: not online within %d s, going back to the previous firmware", CZ_UPDATE_TRIAL_SECONDS);
            esp_ota_mark_app_invalid_rollback_and_reboot();
        }
    }
    u.watcher = NULL;
    vTaskDelete(NULL);
}

bool cz_update_start(cz_agent *agent)
{
    u.agent = agent;
    if (u.server != NULL) {
        return true;
    }
    if (u.version == NULL) {
        u.version = CZ_VERSION;
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    u.on_trial = esp_ota_get_state_partition(running, &state) == ESP_OK && state == ESP_OTA_IMG_PENDING_VERIFY;
    u.previous = previous_firmware_there();
    update_log("update: firmware %s from %s%s", u.version, running != NULL ? running->label : "?", u.on_trial ? ", on trial until it is online" : "");
    if (esp_ota_get_next_update_partition(NULL) == NULL) {
        update_log("update: the partition table has one app slot; updates need two (OTA)");
    }
#if !defined(CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE)
    update_log("update: CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE is off, so a new firmware is never taken back");
#endif

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port = CZ_UPDATE_PORT;
    config.ctrl_port = CZ_UPDATE_PORT + 1; /* apart from another esp_http_server of the project (32768) */
    config.stack_size = 6144;              /* esp_ota_end checks the image on this task */
    config.max_open_sockets = 3;
    config.lru_purge_enable = true;
    config.max_uri_handlers = 8;
    config.recv_wait_timeout = 10;
    config.send_wait_timeout = 10;
    if (httpd_start(&u.server, &config) != ESP_OK) {
        update_log("update: the update server could not be started on port %d", CZ_UPDATE_PORT);
        u.server = NULL;
        return false;
    }
    const httpd_uri_t routes[] = {
        {.uri = "/.cz/ui.json", .method = HTTP_GET, .handler = get_manifest},
        {.uri = "/.cz/ui.html", .method = HTTP_GET, .handler = get_page},
        {.uri = "/state", .method = HTTP_GET, .handler = get_state},
        {.uri = "/update/begin", .method = HTTP_POST, .handler = post_begin},
        {.uri = "/update/piece", .method = HTTP_POST, .handler = post_piece},
        {.uri = "/update/finish", .method = HTTP_POST, .handler = post_finish},
        {.uri = "/update/abort", .method = HTTP_POST, .handler = post_abort},
        {.uri = "/update/rollback", .method = HTTP_POST, .handler = post_rollback},
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++) {
        httpd_register_uri_handler(u.server, &routes[i]);
    }
    if (u.on_trial && u.watcher == NULL) {
        xTaskCreate(watch_trial, "cz_update", 3072, NULL, 4, &u.watcher);
    }
    return true;
}

void cz_update_stop(void)
{
    u.agent = NULL;
    if (u.server != NULL) {
        stop_receiving();
        httpd_stop(u.server);
        u.server = NULL;
    }
}

#else /* a computer: the host build of the library has no firmware to update */

bool cz_update_add(cz_config *config, const char *version)
{
    (void)config;
    (void)version;
    return false;
}

bool cz_update_start(cz_agent *agent)
{
    (void)agent;
    return false;
}

void cz_update_stop(void)
{
}

#endif
