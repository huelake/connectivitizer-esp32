/*
 * Behaviour tests of cz_agent.c against a scripted platform: a fake clock (that crosses the 32-bit
 * wrap-around), a fake HTTP client and fake WebSockets for signaling and relay. The agent's own
 * code runs unchanged; it is included here so that the tests can look at its state.
 *
 * Build (Linux): see build.sh next to this file.
 */
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdint.h>

/* select() on the agent's real sockets (a link's port) without waiting: the fake clock moves instead. */
static uint64_t *fake_clock;
static int fake_select(int count, fd_set *readable, fd_set *writable, fd_set *failed, struct timeval *wait)
{
    struct timeval zero = { 0, 0 };
    int ready = select(count, readable, writable, failed, &zero);
    if (ready == 0 && wait != NULL && fake_clock != NULL) {
        uint64_t ms = (uint64_t)wait->tv_sec * 1000u + (uint64_t)wait->tv_usec / 1000u;
        *fake_clock += ms > 0 ? ms : 1;
    }
    return ready;
}
#define select fake_select

#include "cz_agent.c"

#include "vendor/uECC.h"
/* The control plane's side of ML-DSA: a build of mldsa-native that signs (test_mldsa_config.h). */
#define MLD_CONFIG_FILE "test_mldsa_config.h"
#include "vendor/mldsa_native.h"

/* ---- checks ----------------------------------------------------------------------------- */

static int failures;
static int checks;

#define CHECK(what, condition) check_(what, (condition), __LINE__)
static void check_(const char *what, bool condition, int line)
{
    checks++;
    printf("%s %s (line %d)\n", condition ? "ok  " : "FAIL", what, line);
    if (!condition) {
        failures++;
    }
}

/* ---- the port: a clock the test moves -------------------------------------------------------- */

static uint64_t fake_ms;
static size_t fake_heap = SIZE_MAX;
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;

uint64_t cz_millis64(void) { return fake_ms; }
uint32_t cz_millis(void) { return (uint32_t)fake_ms; }
void cz_sleep_ms(int milliseconds) { fake_ms += (uint64_t)(milliseconds > 0 ? milliseconds : 1); }
void cz_random(uint8_t *out, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        out[i] = (uint8_t)(rng_state >> 24);
    }
}
/* With heap_agent set, each session of that agent holds heap_per_session of the fake heap, given back when it is freed. */
static cz_agent *heap_agent;
static size_t heap_per_session;
size_t cz_free_heap(void)
{
    size_t used = 0;
    for (int i = 0; heap_agent != NULL && i < SESSION_SLOTS; i++) {
        used += heap_agent->sessions[i] != NULL ? heap_per_session : 0;
    }
    return fake_heap > used ? fake_heap - used : 0;
}
const char *cz_platform_name(void) { return "test"; }
uint32_t cz_local_address(void) { return 0; }
void cz_ipv6_enable(void) {}
int cz_local_ipv6(uint8_t (*out)[16], int max) { (void)out; (void)max; return 0; }
/* The real HTTP and WebSocket code is not used; its connection layer is not needed. */
cz_conn *cz_conn_open(const char *host, uint16_t port, bool tls, const char *root_ca_pem, int timeout_ms) { (void)host; (void)port; (void)tls; (void)root_ca_pem; (void)timeout_ms; return NULL; }
int cz_conn_fd(const cz_conn *conn) { (void)conn; return -1; }
bool cz_conn_pending(cz_conn *conn) { (void)conn; return false; }
int cz_conn_read(cz_conn *conn, uint8_t *out, int capacity) { (void)conn; (void)out; (void)capacity; return -1; }
bool cz_conn_write(cz_conn *conn, const uint8_t *data, size_t size, int timeout_ms) { (void)conn; (void)data; (void)size; (void)timeout_ms; return false; }
void cz_conn_close(cz_conn *conn) { (void)conn; }

/* ---- the platform: HTTP -------------------------------------------------------------------- */

typedef struct {
    int status;
    const char *body;
    int retry_after;
} http_answer;

static http_answer login_script[32];
static int login_count;
static int login_used;
static int login_requests;
static int jwks_requests;
static int jwks_status = 200;
static int jwks_retry_after;
static char jwks_document[8192];
static char login_ok[256];
static char last_login_body[1024];

static void login_next(int status, const char *body, int retry_after)
{
    login_script[login_count++] = (http_answer){ status, body, retry_after };
}

int cz_http_request(const cz_url *url, const char *path_suffix, const char *body, const char *root_ca, char *response, size_t capacity, int *retry_after_seconds)
{
    (void)url;
    (void)root_ca;
    if (retry_after_seconds != NULL) {
        *retry_after_seconds = 0;
    }
    if (strcmp(path_suffix, ".well-known/jwks.json") == 0) {
        jwks_requests++;
        cz_copy(response, capacity, jwks_status == 200 ? jwks_document : "{\"error\":\"RATE_LIMITED\"}");
        if (retry_after_seconds != NULL) {
            *retry_after_seconds = jwks_retry_after;
        }
        return jwks_status;
    }
    login_requests++;
    cz_copy(last_login_body, sizeof last_login_body, body != NULL ? body : "");
    http_answer answer = login_used < login_count ? login_script[login_used++] : (http_answer){ 200, login_ok, 0 };
    cz_copy(response, capacity, answer.body);
    if (retry_after_seconds != NULL) {
        *retry_after_seconds = answer.retry_after;
    }
    return answer.status;
}

/* ---- the platform: WebSockets ---------------------------------------------------------------- */

typedef struct {
    uint8_t data[8400]; /* a signaling message of up to 8,191 bytes (protocol section 12) */
    int length;
    int offset;
    bool text;
    bool close;
    uint16_t close_code;
    char close_reason[40];
} frame;

typedef struct {
    bool used;
    cz_ws *ws;
    bool signaling;
    frame in[24];
    int in_head;
    int in_tail;
    frame out[64]; /* what the agent sent, the last 64 */
    int out_count;
} channel;

static channel channels[16];
static channel *signaling;
static channel *last_relay;
static int dummy_conn;

typedef struct {
    bool ok;
    int status;
    int retry_after;
    const char *error;
} ws_answer;

static ws_answer signal_script[32];
static int signal_count;
static int signal_used;

static channel *find_channel(const cz_ws *ws)
{
    for (int i = 0; i < 16; i++) {
        if (channels[i].used && channels[i].ws == ws) {
            return &channels[i];
        }
    }
    return NULL;
}

bool cz_ws_open(cz_ws *ws, const char *url, const char *headers, const char *root_ca, char *error, size_t error_capacity)
{
    (void)headers;
    (void)root_ca;
    memset(ws, 0, sizeof *ws);
    bool is_signal = strstr(url, "/v1/signal") != NULL;
    if (is_signal) {
        ws_answer answer = signal_used < signal_count ? signal_script[signal_used++] : (ws_answer){ true, 101, 0, "" };
        if (!answer.ok) {
            ws->status = answer.status;
            ws->retry_after = answer.retry_after;
            cz_copy(error, error_capacity, answer.error);
            return false;
        }
    }
    channel *found = find_channel(ws);
    if (found != NULL) {
        found->used = false;
    }
    for (int i = 0; i < 16; i++) {
        if (!channels[i].used) {
            memset(&channels[i], 0, sizeof channels[i]);
            channels[i].used = true;
            channels[i].ws = ws;
            channels[i].signaling = is_signal;
            if (is_signal) {
                signaling = &channels[i];
            } else {
                last_relay = &channels[i];
            }
            ws->conn = (cz_conn *)&dummy_conn;
            error[0] = '\0';
            return true;
        }
    }
    return false;
}

int cz_ws_fd(const cz_ws *ws) { (void)ws; return -1; }

bool cz_ws_pending(cz_ws *ws)
{
    channel *c = find_channel(ws);
    return c != NULL && c->in_head != c->in_tail;
}

int cz_ws_read(cz_ws *ws, uint8_t *out, int capacity, bool *text, bool *end)
{
    *text = false;
    *end = false;
    channel *c = find_channel(ws);
    if (c == NULL || ws->closed) {
        return -1;
    }
    if (c->in_head == c->in_tail) {
        return 0;
    }
    frame *f = &c->in[c->in_head % 24];
    if (f->close) {
        ws->closed = true;
        ws->close_code = f->close_code;
        cz_copy(ws->close_reason, sizeof ws->close_reason, f->close_reason);
        c->in_head++;
        return -1;
    }
    int count = f->length - f->offset;
    if (count > capacity) {
        count = capacity;
    }
    memcpy(out, f->data + f->offset, (size_t)count);
    f->offset += count;
    *text = f->text;
    if (f->offset >= f->length) {
        *end = true;
        c->in_head++;
    }
    return count;
}

bool cz_ws_send(cz_ws *ws, bool text, uint8_t *payload, size_t size)
{
    channel *c = find_channel(ws);
    if (c == NULL || ws->closed) {
        return false;
    }
    frame *f = &c->out[c->out_count++ % 64];
    memset(f, 0, sizeof *f);
    memcpy(f->data, payload, size < sizeof f->data ? size : sizeof f->data);
    f->length = (int)size;
    f->text = text;
    if (text && size < sizeof f->data) {
        f->data[size] = '\0';
    }
    return true;
}

void cz_ws_close(cz_ws *ws, uint16_t code)
{
    (void)code;
    channel *c = find_channel(ws);
    if (c != NULL) {
        c->used = false;
        if (c == signaling) {
            signaling = NULL;
        }
    }
    ws->conn = NULL;
}

static void push(channel *c, bool text, const void *data, int length)
{
    frame *f = &c->in[c->in_tail++ % 24];
    memset(f, 0, sizeof *f);
    memcpy(f->data, data, (size_t)length);
    f->length = length;
    f->text = text;
}

static void push_text(channel *c, const char *json)
{
    push(c, true, json, (int)strlen(json));
}

static void push_close(channel *c, uint16_t code, const char *reason)
{
    frame *f = &c->in[c->in_tail++ % 24];
    memset(f, 0, sizeof *f);
    f->close = true;
    f->close_code = code;
    cz_copy(f->close_reason, sizeof f->close_reason, reason);
}

/* The last text the agent sent on signaling that contains `needle`, or NULL. */
static const char *sent_signal(const char *needle)
{
    if (signaling == NULL) {
        return NULL;
    }
    for (int i = signaling->out_count - 1; i >= 0 && i >= signaling->out_count - 64; i--) {
        const char *text = (const char *)signaling->out[i % 64].data;
        if (strstr(text, needle) != NULL) {
            return text;
        }
    }
    return NULL;
}

/* ---- logs ------------------------------------------------------------------------------- */

static char last_lines[16][320];
static int line_count;

static void log_line(const char *line, void *user)
{
    (void)user;
    printf("     [%10.3f s] %s\n", (double)fake_ms / 1000.0, line);
    cz_copy(last_lines[line_count++ % 16], sizeof last_lines[0], line);
}

static bool logged(const char *needle)
{
    for (int i = 0; i < 16; i++) {
        if (strstr(last_lines[i], needle) != NULL) {
            return true;
        }
    }
    return false;
}

static void forget_log(void)
{
    memset(last_lines, 0, sizeof last_lines);
}

/* ---- grants ------------------------------------------------------------------------------- */

/* The two signing keys of the tests: P-256 (private, public x || y) and ML-DSA-44 each. */
static uint8_t signer1[32], public1[64], signer2[32], public2[64];
static uint8_t ml_signer1[MLDSA44_SECRETKEYBYTES], ml_public1[MLDSA44_PUBLICKEYBYTES];
static uint8_t ml_signer2[MLDSA44_SECRETKEYBYTES], ml_public2[MLDSA44_PUBLICKEYBYTES];
#define JWK_SIZE 2200 /* one HYBRID key in a JWKS document */

/* The ML-DSA key that goes with a P-256 key of the tests. */
static const uint8_t *ml_signer_of(const uint8_t *signer)
{
    return signer == signer1 ? ml_signer1 : ml_signer2;
}

static const uint8_t *ml_public_of(const uint8_t *public_key)
{
    return public_key == public1 ? ml_public1 : ml_public2;
}

static int rng_for_uecc(uint8_t *dest, unsigned size)
{
    cz_random(dest, size);
    return 1;
}

static void base64url(const uint8_t *data, size_t size, char *out, size_t capacity)
{
    cz_base64_encode(data, size, out, capacity);
    char *w = out;
    for (char *r = out; *r != '\0'; r++) {
        if (*r == '=') {
            continue;
        }
        *w++ = *r == '+' ? '-' : *r == '/' ? '_' : *r;
    }
    *w = '\0';
}

static void jwk(char *out, size_t capacity, const char *kid, const uint8_t *public_key)
{
    char x[64], y[64], pub[1800];
    base64url(public_key, 32, x, sizeof x);
    base64url(public_key + 32, 32, y, sizeof y);
    base64url(ml_public_of(public_key), MLDSA44_PUBLICKEYBYTES, pub, sizeof pub);
    snprintf(out, capacity, "{\"kty\":\"HYBRID\",\"alg\":\"ML-DSA-44+ES256\",\"crv\":\"P-256\",\"kid\":\"%s\",\"use\":\"sig\",\"x\":\"%s\",\"y\":\"%s\",\"pub\":\"%s\"}",
             kid, x, y, pub);
}

static char *make_grant(const char *kid, const uint8_t *signer, const char *sid, const char *initiator, int64_t issued, int lease)
{
    char header[128], payload[700], h64[200], p64[1000], s64[3400];
    snprintf(header, sizeof header, "{\"alg\":\"ML-DSA-44+ES256\",\"kid\":\"%s\",\"typ\":\"JWT\"}", kid);
    snprintf(payload, sizeof payload,
             "{\"aud\":[\"cz-agent\",\"cz-relay\"],\"jti\":\"%s\",\"ws\":\"w1\",\"ini\":{\"type\":\"app\",\"id\":\"%s\"},\"dev\":{\"id\":\"dev1\"},"
             "\"iat\":%lld,\"exp\":%lld,\"lease\":%d,\"svc\":[\"api\"],\"modes\":[\"e2e-relay\"],\"e2e\":\"shared-key\",\"relay\":\"wss://relay.test/v1/relay\"}",
             sid, initiator, (long long)issued, (long long)(issued + 60), lease);
    base64url((const uint8_t *)header, strlen(header), h64, sizeof h64);
    base64url((const uint8_t *)payload, strlen(payload), p64, sizeof p64);
    char *token = (char *)malloc(6144);
    snprintf(token, 6144, "%s.%s", h64, p64);
    /* The hybrid signature (protocol section 2): ML-DSA-44 with its context, then ES256, over the same input. */
    static const uint8_t context[] = { 'c', 'z', '-', 'j', 'w', 's', '-', 'v', '1' };
    uint8_t digest[32], signature[MLDSA44_BYTES + 64];
    if (test_mldsa44_signature(signature, (const uint8_t *)token, strlen(token), context, sizeof context, ml_signer_of(signer)) != 0) {
        abort();
    }
    cz_sha256(token, strlen(token), digest);
    uECC_sign(signer, digest, 32, signature + MLDSA44_BYTES, uECC_secp256r1());
    base64url(signature, sizeof signature, s64, sizeof s64);
    strcat(token, ".");
    strcat(token, s64);
    return token;
}

/* ---- the calling app: a relay peer that runs the initiator's side ------------------------------ */

typedef struct {
    char sid[40];
    char *token;
    channel *relay;
    cz_noise_transport keys;
} app;

static uint8_t the_key[32];
static uint8_t wrong_key[32];

static cz_session *find(cz_agent *agent, const char *sid)
{
    for (int i = 0; i < SESSION_SLOTS; i++) {
        if (agent->sessions[i] != NULL && strcmp(agent->sessions[i]->grant.session_id, sid) == 0) {
            return agent->sessions[i];
        }
    }
    return NULL;
}

static void poll_for(cz_agent *agent, uint32_t milliseconds)
{
    uint64_t until = fake_ms + milliseconds;
    int guard = 0;
    while (fake_ms < until && guard++ < 200000) {
        cz_agent_poll(agent, 10);
    }
}

static void poll_a_little(cz_agent *agent)
{
    for (int i = 0; i < 20; i++) {
        cz_agent_poll(agent, 10);
    }
}

static void offer(cz_agent *agent, app *a, const char *sid, const char *initiator, const char *kid, const uint8_t *signer)
{
    char message[8000];
    cz_copy(a->sid, sizeof a->sid, sid);
    a->token = make_grant(kid, signer, sid, initiator, agent_now(agent), 300);
    snprintf(message, sizeof message, "{\"t\":\"connect.offer\",\"d\":{\"sid\":\"%s\",\"grant\":\"%s\",\"peer\":{\"type\":\"app\",\"id\":\"%s\",\"name\":\"%s\",\"caps\":[\"mux.yamux\"]}}}",
             sid, a->token, initiator, initiator);
    last_relay = NULL;
    push_text(signaling, message);
    poll_a_little(agent);
    a->relay = last_relay;
}

/* The app arrives at the relay and runs its handshake with `key`. True when the device answered with a handshake message. */
static bool app_handshake(cz_agent *agent, app *a, const uint8_t *key)
{
    char prologue[160], hash[65];
    uint8_t digest[32];
    cz_sha256(a->token, strlen(a->token), digest);
    cz_hex(digest, 32, hash);
    int prologue_size = snprintf(prologue, sizeof prologue, "cz-e2e-shared-key/2|%s|%s", a->sid, hash);
    push_text(a->relay, "{\"t\":\"paired\"}");
    poll_a_little(agent);

    static cz_noise_handshake hs;
    uint8_t ephemeral[32], kem_seed[CZ_KEM_SEED_SIZE], message[2 + CZ_HANDSHAKE_FIRST_SIZE];
    cz_random(ephemeral, sizeof ephemeral);
    cz_random(kem_seed, sizeof kem_seed);
    if (!cz_noise_initiate(&hs, (const uint8_t *)prologue, (size_t)prologue_size, key, ephemeral, kem_seed, NULL, 0, message + 2)) {
        return false;
    }
    message[0] = (uint8_t)(CZ_HANDSHAKE_FIRST_SIZE >> 8);
    message[1] = (uint8_t)CZ_HANDSHAKE_FIRST_SIZE;
    int sent_before = a->relay->out_count;
    push(a->relay, false, message, sizeof message);
    poll_a_little(agent);
    if (a->relay->out_count == sent_before) {
        return false;
    }
    frame *answer = &a->relay->out[sent_before % 64];
    if (answer->length != 2 + CZ_HANDSHAKE_SECOND_SIZE || answer->data[0] != (CZ_HANDSHAKE_SECOND_SIZE >> 8) || answer->data[1] != (CZ_HANDSHAKE_SECOND_SIZE & 255)) {
        return false;
    }
    return cz_noise_initiate_finish(&hs, answer->data + 2, CZ_HANDSHAKE_SECOND_SIZE, NULL, &a->keys);
}

/*
 * A control-stream message from the app (stream 1; `open` sends SYN with it). A long one (a lease
 * renewal) takes several mux frames, each in an encrypted message of its own, as the other SDKs send it.
 */
static void app_control(cz_agent *agent, app *a, const char *json, bool open)
{
    static uint8_t data[4 + CONTROL_SIZE];
    size_t length = strlen(json);
    put32(data, (uint32_t)length);
    memcpy(data + 4, json, length);
    size_t total = 4 + length;
    for (size_t offset = 0; offset < total; offset += MAX_DATA) {
        uint8_t message[2 + CZ_MAX_PLAINTEXT + CZ_TAG_SIZE];
        size_t chunk = total - offset < MAX_DATA ? total - offset : MAX_DATA;
        uint8_t *plain = message + 2;
        memset(plain, 0, 12);
        plain[1] = MUX_DATA;
        plain[3] = open && offset == 0 ? FLAG_SYN : 0;
        put32(plain + 4, 1);
        put32(plain + 8, (uint32_t)chunk);
        memcpy(plain + 12, data + offset, chunk);
        size_t plain_size = 12 + chunk;
        cz_noise_encrypt(&a->keys, plain, plain_size);
        message[0] = (uint8_t)((plain_size + 16) >> 8);
        message[1] = (uint8_t)(plain_size + 16);
        push(a->relay, false, message, (int)(2 + plain_size + 16));
    }
    poll_a_little(agent);
}

/*
 * What the agent sent on the control stream (stream 1) to the peer `a` in the relay's frames from
 * `first` on, as the peer reads it: decrypted and joined. The messages before `first` were not read
 * by the test, so the counter of the first one is found by trying.
 */
static size_t peer_control_bytes(app *a, int first, uint8_t *out, size_t capacity)
{
    size_t used = 0;
    bool synced = false;
    for (int i = first; i < a->relay->out_count; i++) {
        frame *f = &a->relay->out[i % 64];
        if (f->text || f->length < 2 + CZ_TAG_SIZE + MUX_HEADER) {
            continue;
        }
        static uint8_t plain[2 + CZ_MAX_PLAINTEXT + CZ_TAG_SIZE];
        size_t size = (size_t)f->length - 2;
        bool opened = false;
        for (int tries = 0; tries < (synced ? 1 : 200) && !opened; tries++) {
            memcpy(plain, f->data + 2, size);
            cz_noise_transport attempt = a->keys;
            opened = cz_noise_decrypt(&attempt, plain, size);
            if (opened) {
                a->keys = attempt;
            } else {
                a->keys.receive_counter++;
            }
        }
        if (!opened) {
            return 0;
        }
        synced = true;
        uint32_t stream = get32(plain + 4);
        uint32_t length = get32(plain + 8);
        if (plain[1] == MUX_DATA && stream == 1 && used + length <= capacity) {
            memcpy(out + used, plain + MUX_HEADER, length);
            used += length;
        }
    }
    return used;
}

static void app_bind(cz_agent *agent, app *a)
{
    char json[300], hash[65];
    uint8_t digest[32];
    cz_sha256(a->token, strlen(a->token), digest);
    cz_hex(digest, 32, hash);
    snprintf(json, sizeof json, "{\"bind\":{\"sid\":\"%s\",\"grant\":\"%s\",\"role\":\"initiator\",\"mode\":\"e2e-relay\"}}", a->sid, hash);
    app_control(agent, a, json, true);
}

/* ---- agents ------------------------------------------------------------------------------- */

static uint16_t link_port; /* non-zero: the next agent has a link to cam/api on this local port */

static bool replace_when_full; /* cz_config.replace_when_full of the next new_agent */

static cz_agent *new_agent(const char *app_version)
{
    static char key_text[64] = "czs_";
    char encoded[64];
    cz_base64_encode(the_key, 32, encoded, sizeof encoded);
    base64url(the_key, 32, key_text + 4, sizeof key_text - 4);
    (void)encoded;
    cz_config config;
    memset(&config, 0, sizeof config);
    config.api_url = "https://api.test/api";
    config.device_key = "czd_testkey";
    config.name = "lamp";
    config.shared_keys[0] = key_text;
    config.services[0].name = "api";
    config.services[0].port = 9;
    config.services[0].protocol = "http";
    config.disable_peer_to_peer = true;
    config.log = log_line;
    config.app_version = app_version;
    config.replace_when_full = replace_when_full;
    if (link_port != 0) {
        config.links[0].device = "cam";
        config.links[0].service = "api";
        config.links[0].local_port = link_port;
    }
    for (int i = 0; i < 16; i++) {
        channels[i].used = false;
    }
    signaling = NULL;
    login_count = login_used = login_requests = 0;
    signal_count = signal_used = 0;
    return cz_agent_create(&config);
}

static int32_t wait_left(const cz_agent *agent)
{
    return (int32_t)(agent->next_attempt - cz_millis());
}

/* Moves the clock to the agent's next attempt and lets it make it. Returns the time of the attempt. */
static uint64_t jump_to_attempt(cz_agent *agent)
{
    int32_t left = wait_left(agent);
    if (left > 0) {
        fake_ms += (uint64_t)left;
    }
    uint64_t at = fake_ms;
    cz_agent_poll(agent, 10);
    return at;
}

static void welcome(cz_agent *agent, int64_t server_time)
{
    char message[200];
    snprintf(message, sizeof message, "{\"t\":\"welcome\",\"re\":\"1\",\"d\":{\"endpointType\":\"device\",\"endpointId\":\"dev1\",\"serverTime\":%lld,\"stunServers\":[],\"heartbeatSeconds\":25}}",
             (long long)server_time);
    push_text(signaling, message);
    poll_a_little(agent);
}

/* ---- tests -------------------------------------------------------------------------------- */

static const int64_t T0 = 1800000000; /* the platform's clock at the start, Unix seconds */

static void test_backoff(void)
{
    printf("\n== back-off (protocol section 8.1)\n");
    fake_ms = 5000;
    cz_agent *agent = new_agent(NULL);
    CHECK("created", agent != NULL);
    int32_t first = wait_left(agent);
    CHECK("a device waits 0 to 1 s before its first login", first >= 0 && first <= 1000);

    /* 1. The login is refused with 503 and Retry-After: 40 s plus up to 25 %. */
    login_next(503, "{\"error\":\"SIGNALING_UNAVAILABLE\"}", 40);
    jump_to_attempt(agent);
    int32_t wait = wait_left(agent);
    printf("     wait %d ms, back-off %u\n", (int)wait, (unsigned)agent->backoff);
    CHECK("login 503 Retry-After 40: waits 40 to 50 s", wait >= 40000 && wait <= 50000);
    CHECK("... and the back-off doubles", agent->backoff == 2000);
    CHECK("... and is logged with the platform's code", logged("platform unavailable (SIGNALING_UNAVAILABLE); retrying in 4"));

    /* 2. The WebSocket is refused with 503, no Retry-After: half to the whole back-off (2 s). */
    signal_script[signal_count++] = (ws_answer){ false, 503, 0, "SIGNALING_UNAVAILABLE" };
    login_next(200, login_ok, 0);
    jump_to_attempt(agent);
    wait = wait_left(agent);
    CHECK("signaling 503 without Retry-After: waits 1 to 2 s", wait >= 1000 && wait <= 2000);
    CHECK("... back-off 4 s", agent->backoff == 4000);

    /* 3. An error reply to hello with retryAfter. */
    login_next(200, login_ok, 0);
    jump_to_attempt(agent);
    CHECK("connected, hello sent", agent->signal_open && sent_signal("\"hello\"") != NULL);
    const char *hello = sent_signal("\"hello\"");
    CHECK("hello names sdk esp32", hello != NULL && strstr(hello, "\"sdk\":\"esp32\"") != NULL);
    CHECK("hello names sdkVersion", hello != NULL && strstr(hello, "\"sdkVersion\":\"" CZ_VERSION "\"") != NULL);
    CHECK("hello names protocol 3", hello != NULL && strstr(hello, "\"protocol\":3,") != NULL);
    CHECK("hello: agentVersion is the library's when the firmware names none", hello != NULL && strstr(hello, "\"agentVersion\":\"" CZ_VERSION "\"") != NULL);
    push_text(signaling, "{\"t\":\"error\",\"re\":\"1\",\"d\":{\"code\":\"SIGNALING_UNAVAILABLE\",\"message\":\"busy\",\"retryAfter\":20}}");
    push_close(signaling, 4401, "SIGNALING_UNAVAILABLE");
    cz_agent_poll(agent, 10);
    wait = wait_left(agent);
    printf("     wait %d ms, back-off %u\n", (int)wait, (unsigned)agent->backoff);
    CHECK("hello refused with retryAfter 20: waits 20 to 25 s", !agent->signal_open && wait >= 20000 && wait <= 25000);
    CHECK("... back-off 8 s", agent->backoff == 8000);

    /* 4. No welcome within 10 s. */
    uint64_t opened = jump_to_attempt(agent);
    CHECK("connected again", agent->signal_open);
    while (agent->signal_open && fake_ms - opened < 20000) {
        cz_agent_poll(agent, 10);
    }
    wait = wait_left(agent);
    printf("     closed after %llu ms, wait %d ms\n", (unsigned long long)(fake_ms - opened), (int)wait);
    CHECK("no welcome: given up after 10 s", fake_ms - opened >= 10000 && fake_ms - opened < 10100);
    CHECK("... waits 4 to 8 s", wait >= 4000 && wait <= 8000);
    CHECK("... back-off 16 s", agent->backoff == 16000);

    /* 5. Lost before welcome. */
    jump_to_attempt(agent);
    CHECK("connected again", agent->signal_open);
    push_close(signaling, 1006, "");
    cz_agent_poll(agent, 10);
    wait = wait_left(agent);
    CHECK("lost before welcome: waits 8 to 16 s", wait >= 8000 && wait <= 16000);
    CHECK("... back-off 32 s", agent->backoff == 32000);

    /* 5b. More of the same: the back-off stops at 5 minutes, waits 150 to 300 s. */
    for (int i = 0; i < 4; i++) {
        jump_to_attempt(agent);
        push_close(signaling, 1006, "");
        cz_agent_poll(agent, 10);
    }
    wait = wait_left(agent);
    CHECK("back-off 5 minutes at the most", agent->backoff == 300000);
    CHECK("... waits 128 to 256 s on the way there", wait >= 128000 && wait <= 256000);

    /* 6. Welcome resets; a welcomed connection lost waits 1 to 5 s. */
    jump_to_attempt(agent);
    welcome(agent, T0);
    CHECK("online", agent->state == CZ_STATE_ONLINE && agent->backoff == 1000);
    push_close(signaling, 1006, "");
    cz_agent_poll(agent, 10);
    wait = wait_left(agent);
    CHECK("a welcomed connection lost: waits 1 to 5 s", wait >= 1000 && wait <= 5000);
    CHECK("... and the back-off doubles, as after every loss", agent->backoff == 2000);

    /* 7. CONFLICT: 15 to 30 s. */
    jump_to_attempt(agent);
    welcome(agent, T0);
    push_close(signaling, 4401, "CONFLICT");
    cz_agent_poll(agent, 10);
    wait = wait_left(agent);
    CHECK("CONFLICT: waits 15 to 30 s", wait >= 15000 && wait <= 30000);
    CHECK("... and keeps going", agent->state != CZ_STATE_REFUSED);
    CHECK("... and the back-off doubles (1 s after welcome, now 2 s)", agent->backoff == 2000);

    /* 8. A token the signaling connection does not accept: logs in again. */
    signal_script[signal_count++] = (ws_answer){ false, 401, 0, "UNAUTHENTICATED" };
    jump_to_attempt(agent);
    CHECK("signaling 401: not stopped", agent->state != CZ_STATE_REFUSED && !agent->signal_open);
    wait = wait_left(agent);
    CHECK("... waits with the back-off (1 to 2 s)", wait >= 1000 && wait <= 2000);
    int logins = login_requests;
    jump_to_attempt(agent);
    CHECK("... and logs in again", login_requests == logins + 1);
    CHECK("connected", agent->signal_open);
    push_text(signaling, "{\"t\":\"error\",\"re\":\"1\",\"d\":{\"code\":\"UNAUTHENTICATED\"}}");
    cz_agent_poll(agent, 10);
    CHECK("hello refused UNAUTHENTICATED: not stopped", agent->state != CZ_STATE_REFUSED && !agent->signal_open);

    /* 9. A 401 at the login without a code (something in between): not for good. */
    login_next(401, "<html>401</html>", 0);
    jump_to_attempt(agent);
    CHECK("login 401 without a code: not stopped", agent->state != CZ_STATE_REFUSED);

    /* 10. Revoked: stops. */
    login_next(401, "{\"error\":\"CREDENTIAL_REVOKED\"}", 0);
    jump_to_attempt(agent);
    CHECK("login 401 CREDENTIAL_REVOKED: stopped", agent->state == CZ_STATE_REFUSED && strcmp(agent->last_error, "CREDENTIAL_REVOKED") == 0);
    cz_agent_destroy(agent);

    fake_ms = 5000;
    agent = new_agent("fw-2.3.1");
    jump_to_attempt(agent);
    CHECK("the login names the firmware's version", strstr(last_login_body, "\"agentVersion\":\"fw-2.3.1\"") != NULL);
    hello = sent_signal("\"hello\"");
    CHECK("hello: agentVersion is the firmware's", hello != NULL && strstr(hello, "\"agentVersion\":\"fw-2.3.1\"") != NULL);
    CHECK("hello: sdkVersion stays the library's", hello != NULL && strstr(hello, "\"sdkVersion\":\"" CZ_VERSION "\"") != NULL);
    welcome(agent, T0);
    push_close(signaling, 4401, "DEVICE_REVOKED");
    cz_agent_poll(agent, 10);
    CHECK("closed with DEVICE_REVOKED: stopped", agent->state == CZ_STATE_REFUSED);
    cz_agent_destroy(agent);

    /* INVALID_REQUEST in reply to hello: tried again, not stopped (protocol section 8.1). */
    fake_ms = 5000;
    agent = new_agent("fw-2.3.1");
    jump_to_attempt(agent);
    CHECK("connected", agent->signal_open);
    push_text(signaling, "{\"t\":\"error\",\"re\":\"1\",\"d\":{\"code\":\"INVALID_REQUEST\"}}");
    cz_agent_poll(agent, 10);
    CHECK("hello refused INVALID_REQUEST: not stopped", agent->state != CZ_STATE_REFUSED && !agent->signal_open);
    {
        int logins = login_requests;
        jump_to_attempt(agent);
        CHECK("... and tries again", login_requests == logins + 1 || agent->signal_open);
    }
    cz_agent_destroy(agent);

    /* A library older than the platform accepts: stopped, and lastError() says why. */
    fake_ms = 5000;
    agent = new_agent("fw-2.3.1");
    jump_to_attempt(agent);
    CHECK("connected", agent->signal_open);
    push_text(signaling, "{\"t\":\"error\",\"re\":\"1\",\"d\":{\"code\":\"PROTOCOL_UNSUPPORTED\",\"minProtocol\":2}}");
    cz_agent_poll(agent, 10);
    CHECK("hello refused PROTOCOL_UNSUPPORTED: stopped", agent->state == CZ_STATE_REFUSED && strcmp(agent->last_error, "PROTOCOL_UNSUPPORTED") == 0);
    cz_agent_destroy(agent);

    {
        cz_config config;
        memset(&config, 0, sizeof config);
        config.device_key = "czd_x";
        config.name = "lamp";
        config.shared_keys[0] = "czs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        config.app_version = "0123456789012345678901234567890123456789x";
        CHECK("an app version over 40 characters is refused", cz_agent_create(&config) == NULL);
    }
}

static void test_sessions(void)
{
    printf("\n== sessions: the running one is replaced only after the new one proved its key; the clock wraps\n");
    /* The 32-bit millisecond clock wraps around 3 s into this test. */
    fake_ms = 0xFFFFFFFFull - 3000;
    fake_heap = SIZE_MAX;
    char key1[JWK_SIZE], key2[JWK_SIZE];
    jwk(key1, sizeof key1, "k1", public1);
    jwk(key2, sizeof key2, "k2", public2);
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s]}", key1);
    jwks_requests = 0;

    cz_agent *agent = new_agent(NULL);
    jump_to_attempt(agent);
    welcome(agent, T0);
    uint64_t welcomed_ms = fake_ms;
    CHECK("online", agent->state == CZ_STATE_ONLINE);

    app first, attacker, third, fourth;
    offer(agent, &first, "s1", "app1", "k1", signer1);
    CHECK("the keys were fetched for an unknown kid", jwks_requests == 1);
    CHECK("offer 1 accepted", sent_signal("\"sid\":\"s1\",\"accept\":true") != NULL && first.relay != NULL);
    CHECK("session 1 handshake", app_handshake(agent, &first, the_key));
    app_bind(agent, &first);
    cz_session *s1 = find(agent, "s1");
    CHECK("session 1 established", s1 != NULL && s1->established && !s1->ended && s1->proven);
    poll_for(agent, 3000);
    CHECK("the clock has wrapped around", (uint32_t)fake_ms < 100000u && agent->signal_open && find(agent, "s1") != NULL);
    int64_t expected = T0 + (int64_t)((fake_ms - welcomed_ms) / 1000u);
    CHECK("agent_now runs on across the wrap-around", llabs(agent_now(agent) - expected) <= 1);

    /* Someone with an access rule but without the key. */
    offer(agent, &attacker, "s2", "app2", "k1", signer1);
    CHECK("offer 2 accepted (the platform authorised it)", sent_signal("\"sid\":\"s2\",\"accept\":true") != NULL && attacker.relay != NULL);
    s1 = find(agent, "s1");
    CHECK("session 1 still runs while session 2 has not proved anything", s1 != NULL && !s1->ended);
    CHECK("session 2 handshake with another key fails", !app_handshake(agent, &attacker, wrong_key));
    poll_a_little(agent);
    s1 = find(agent, "s1");
    CHECK("session 2 is gone", find(agent, "s2") == NULL);
    CHECK("session 1 survived the caller without the key", s1 != NULL && !s1->ended && s1->established);

    /* Short of memory: refused rather than squeezed next to a running session. */
    fake_heap = 40 * 1024;
    app starved;
    offer(agent, &starved, "s5", "app5", "k1", signer1);
    CHECK("short of heap: refused", sent_signal("\"sid\":\"s5\",\"accept\":false,\"error\":\"DEVICE_REJECTED\"") != NULL && find(agent, "s5") == NULL);
    s1 = find(agent, "s1");
    CHECK("session 1 still runs", s1 != NULL && !s1->ended);
    fake_heap = SIZE_MAX;

    /* Several unproven offers: the newest one takes the waiting place, session 1 stays. */
    offer(agent, &third, "s3", "app3", "k1", signer1);
    offer(agent, &fourth, "s4", "app4", "k1", signer1);
    CHECK("offer 4 took the place of offer 3, which had not proved itself", find(agent, "s3") == NULL && find(agent, "s4") != NULL);
    s1 = find(agent, "s1");
    CHECK("session 1 still runs", s1 != NULL && !s1->ended);

    /* The real user's new app: it proves the key, then it replaces session 1. */
    CHECK("session 4 handshake with the key", app_handshake(agent, &fourth, the_key));
    poll_a_little(agent);
    CHECK("session 1 ended once session 4 proved the key", find(agent, "s1") == NULL);
    app_bind(agent, &fourth);
    cz_session *s4 = find(agent, "s4");
    CHECK("session 4 established", s4 != NULL && s4->established);

    /* A lease renewal signed with a key the device has not met (protocol section 11.6). */
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s,%s]}", key1, key2);
    poll_for(agent, 31000);
    s4 = find(agent, "s4");
    int64_t lease_before = s4 != NULL ? s4->lease_expires : 0;
    int requests_before = jwks_requests;
    char *renewal = make_grant("k2", signer2, "s4", "app4", agent_now(agent), 300);
    char json[7000];
    snprintf(json, sizeof json, "{\"lease\":{\"grant\":\"%s\"}}", renewal);
    app_control(agent, &fourth, json, false);
    s4 = find(agent, "s4");
    CHECK("the keys were fetched for the renewal's unknown kid", jwks_requests == requests_before + 1);
    CHECK("the renewal with the new key prolonged the lease", s4 != NULL && s4->lease_expires > lease_before);
    free(renewal);

    /* Another unknown kid within 30 s: no second fetch. */
    renewal = make_grant("k9", signer2, "s4", "app4", agent_now(agent), 300);
    snprintf(json, sizeof json, "{\"lease\":{\"grant\":\"%s\"}}", renewal);
    lease_before = s4 != NULL ? s4->lease_expires : 0;
    app_control(agent, &fourth, json, false);
    s4 = find(agent, "s4");
    CHECK("at most one fetch in 30 s", jwks_requests == requests_before + 1);
    CHECK("an unknown key does not prolong the lease", s4 != NULL && s4->lease_expires == lease_before);
    free(renewal);

    /* 60 days later the platform's time still is right: offers are not GRANT_EXPIRED and leases hold. */
    welcomed_ms = fake_ms;
    int64_t now_before = agent_now(agent);
    fake_ms += 60ull * 24 * 3600 * 1000;
    CHECK("60 days later agent_now has moved 60 days", agent_now(agent) - now_before == 60ll * 24 * 3600);
    poll_a_little(agent);
    CHECK("a session whose lease ran out is ended", find(agent, "s4") == NULL);
    /* The platform went silent all that time: the agent reconnects, and this time no serverTime arrives. */
    CHECK("the silence was noticed", !agent->signal_open);
    jump_to_attempt(agent);
    CHECK("connected again", agent->signal_open);
    welcome(agent, 0);
    app late;
    offer(agent, &late, "s6", "app6", "k1", signer1);
    CHECK("an offer 60 days later is accepted", sent_signal("\"sid\":\"s6\",\"accept\":true") != NULL);

    cz_agent_destroy(agent);
    free(first.token);
    free(attacker.token);
    free(third.token);
    free(fourth.token);
    free(starved.token);
    free(late.token);
}

/* ---- helpers for key rotation, RATE_LIMITED and reconnecting with sessions ------------------ */

static void welcome_with(cz_agent *agent, int64_t server_time, const char *grant_keys)
{
    char message[400];
    snprintf(message, sizeof message,
             "{\"t\":\"welcome\",\"re\":\"1\",\"d\":{\"endpointType\":\"device\",\"endpointId\":\"dev1\",\"serverTime\":%lld,\"stunServers\":[],\"heartbeatSeconds\":25,\"grantKeys\":%s}}",
             (long long)server_time, grant_keys);
    push_text(signaling, message);
    poll_a_little(agent);
}

static bool key_cached(const cz_agent *agent, const char *kid)
{
    return grant_key_known(agent, kid);
}

/* How many of the texts the agent sent on the current signaling connection (the last 64) contain `needle`. */
static int count_signal(const char *needle)
{
    int count = 0;
    if (signaling == NULL) {
        return 0;
    }
    for (int i = signaling->out_count - 1; i >= 0 && i >= signaling->out_count - 64; i--) {
        if (strstr((const char *)signaling->out[i % 64].data, needle) != NULL) {
            count++;
        }
    }
    return count;
}

/* The "id" of the last text sent on signaling that contains `needle`, or "". */
static void sent_id(const char *needle, char *out, size_t capacity)
{
    const char *text = sent_signal(needle);
    const char *at = text != NULL ? strstr(text, "\"id\":\"") : NULL;
    out[0] = '\0';
    if (at != NULL) {
        at += 6;
        size_t n = 0;
        while (at[n] != '"' && at[n] != '\0' && n + 1 < capacity) {
            out[n] = at[n];
            n++;
        }
        out[n] = '\0';
    }
}

/* Polls while the platform keeps talking, so that the agent does not take the silence for a lost connection. */
static void poll_alive(cz_agent *agent, uint32_t milliseconds)
{
    uint64_t until = fake_ms + milliseconds;
    while (fake_ms < until) {
        uint64_t left = until - fake_ms;
        if (signaling != NULL) {
            push_text(signaling, "{\"t\":\"pong\"}");
        }
        poll_for(agent, left > 20000 ? 20000 : (uint32_t)left);
    }
}

static int local_connect(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = htonl(0x7f000001u);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&to, sizeof to) != 0) {
        close(fd);
        fd = -1;
    }
    return fd;
}

/*
 * The link's request was sent: the platform grants it, the device "cam" accepts and runs its side of
 * the handshake and the bind (responder). `a` receives the session's keys as the device sees them.
 */
static bool link_established(cz_agent *agent, app *a, const char *sid)
{
    char id[16], message[8000];
    sent_id("\"connect.request\"", id, sizeof id);
    cz_copy(a->sid, sizeof a->sid, sid);
    a->token = make_grant("k1", signer1, sid, "dev1", agent_now(agent), 300);
    snprintf(message, sizeof message, "{\"t\":\"connect.grant\",\"re\":\"%s\",\"d\":{\"sid\":\"%s\",\"grant\":\"%s\",\"peer\":{\"type\":\"device\",\"id\":\"cam\",\"name\":\"cam\",\"caps\":[\"mux.yamux\"]}}}",
             id, sid, a->token);
    push_text(signaling, message);
    poll_a_little(agent);
    last_relay = NULL;
    snprintf(message, sizeof message, "{\"t\":\"connect.answer\",\"d\":{\"sid\":\"%s\",\"accept\":true}}", sid);
    push_text(signaling, message);
    poll_a_little(agent);
    a->relay = last_relay;
    if (a->relay == NULL) {
        return false;
    }
    int sent_before = a->relay->out_count;
    push_text(a->relay, "{\"t\":\"paired\"}");
    poll_a_little(agent);
    if (a->relay->out_count != sent_before + 1 || a->relay->out[sent_before % 64].length != 2 + CZ_HANDSHAKE_FIRST_SIZE) {
        return false;
    }
    char prologue[160], hash[65];
    uint8_t digest[32], ephemeral[32], kem_random[CZ_KEM_RANDOM_SIZE], reply[2 + CZ_HANDSHAKE_SECOND_SIZE];
    cz_sha256(a->token, strlen(a->token), digest);
    cz_hex(digest, 32, hash);
    int prologue_size = snprintf(prologue, sizeof prologue, "cz-e2e-shared-key/2|%s|%s", sid, hash);
    static cz_noise_handshake hs;
    if (!cz_noise_respond_begin(&hs, (const uint8_t *)prologue, (size_t)prologue_size, the_key, a->relay->out[sent_before % 64].data + 2,
                                CZ_HANDSHAKE_FIRST_SIZE, NULL)) {
        return false;
    }
    cz_random(ephemeral, sizeof ephemeral);
    cz_random(kem_random, sizeof kem_random);
    if (!cz_noise_respond_finish(&hs, ephemeral, kem_random, NULL, 0, reply + 2, &a->keys)) {
        return false;
    }
    reply[0] = (uint8_t)(CZ_HANDSHAKE_SECOND_SIZE >> 8);
    reply[1] = (uint8_t)CZ_HANDSHAKE_SECOND_SIZE;
    push(a->relay, false, reply, sizeof reply);
    poll_a_little(agent);
    char json[300];
    snprintf(json, sizeof json, "{\"bind\":{\"sid\":\"%s\",\"grant\":\"%s\",\"role\":\"device\",\"mode\":\"e2e-relay\"}}", sid, hash);
    app_control(agent, a, json, false);
    cz_session *session = find(agent, sid);
    return session != NULL && session->established && !session->ended;
}

/* The relay got a text containing `needle` from the agent. */
static bool relay_got(const channel *relay, const char *needle)
{
    for (int i = relay->out_count - 1; i >= 0 && i >= relay->out_count - 64; i--) {
        if (relay->out[i % 64].text && strstr((const char *)relay->out[i % 64].data, needle) != NULL) {
            return true;
        }
    }
    return false;
}

/* ---- tests: key rotation (protocol section 11.6) ------------------------------------------------- */

/* cz_config.replace_when_full: the new connection gets the memory of the oldest one instead of being refused. */
static void test_replace_when_full(void)
{
    printf("\n== replace_when_full: short of memory, the oldest session makes room for the new one\n");
    fake_heap = SIZE_MAX;
    char key1[JWK_SIZE];
    jwk(key1, sizeof key1, "k1", public1);
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s]}", key1);
    replace_when_full = true;
    cz_agent *agent = new_agent(NULL);
    replace_when_full = false;
    jump_to_attempt(agent);
    welcome(agent, T0);
    CHECK("online", agent->state == CZ_STATE_ONLINE);

    app viewer, phone;
    offer(agent, &viewer, "r1", "viewer", "k1", signer1);
    CHECK("session r1 handshake", app_handshake(agent, &viewer, the_key));
    app_bind(agent, &viewer);
    cz_session *r1 = find(agent, "r1");
    CHECK("session r1 established", r1 != NULL && r1->established && r1->proven);

    /* 100 KB, 40 KB a session: 60 KB free next to r1, less than CZ_SESSION_HEAP (72 KB), 100 KB once it is gone. */
    heap_agent = agent;
    heap_per_session = 40 * 1024;
    fake_heap = 100 * 1024;
    offer(agent, &phone, "r2", "phone", "k1", signer1);
    CHECK("offer r2 accepted although the memory was short", sent_signal("\"sid\":\"r2\",\"accept\":true") != NULL && phone.relay != NULL);
    CHECK("session r1 made room for it", find(agent, "r1") == NULL);
    CHECK("session r2 handshake", app_handshake(agent, &phone, the_key));
    app_bind(agent, &phone);
    cz_session *r2 = find(agent, "r2");
    CHECK("session r2 established", r2 != NULL && r2->established && !r2->ended);

    /* Next to r2, 60 KB is short again: r2 makes room, and with nothing else running the memory check does not apply. */
    fake_heap = 60 * 1024;
    app third;
    offer(agent, &third, "r3", "third", "k1", signer1);
    CHECK("offer r3 accepted: with r2 gone the device runs nothing, and the heap check only applies next to running sessions",
          sent_signal("\"sid\":\"r3\",\"accept\":true") != NULL && find(agent, "r2") == NULL);

    heap_agent = NULL;
    heap_per_session = 0;
    fake_heap = SIZE_MAX;
    cz_agent_destroy(agent);
    free(viewer.token);
    free(phone.token);
    free(third.token);
}

static void test_key_rotation(void)
{
    printf("\n== key rotation: welcome.grantKeys, forgotten keys, JWKS on unknown kid, 429 on the JWKS\n");
    fake_ms = 1000000;
    fake_heap = SIZE_MAX;
    link_port = 0;
    char key1[JWK_SIZE], key2[JWK_SIZE], key3[JWK_SIZE];
    jwk(key1, sizeof key1, "k1", public1);
    jwk(key2, sizeof key2, "k2", public2);
    jwk(key3, sizeof key3, "k3", public2);
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s,%s]}", key1, key2);
    jwks_requests = 0;
    jwks_status = 200;
    jwks_retry_after = 0;

    cz_agent *agent = new_agent(NULL);
    jump_to_attempt(agent);
    welcome(agent, T0);
    app first;
    offer(agent, &first, "r1", "app1", "k1", signer1);
    CHECK("session r1 handshake", app_handshake(agent, &first, the_key));
    app_bind(agent, &first);
    CHECK("both keys are cached", key_cached(agent, "k1") && key_cached(agent, "k2") && jwks_requests == 1);

    /* The platform retired k1: the next welcome names only k2. */
    push_close(signaling, 1006, "");
    poll_a_little(agent);
    CHECK("signaling lost; session r1 runs on", !agent->signal_open && find(agent, "r1") != NULL && find(agent, "r1")->established);
    jump_to_attempt(agent);
    welcome_with(agent, agent_now(agent), "[\"k2\"]");
    CHECK("welcome without k1: k1 forgotten, k2 kept", !key_cached(agent, "k1") && key_cached(agent, "k2"));
    CHECK("... nothing fetched for it", jwks_requests == 1);
    CHECK("... session r1 still runs", find(agent, "r1") != NULL && !find(agent, "r1")->ended);

    poll_alive(agent, 31000); /* a fetch would be allowed again */
    cz_session *r1 = find(agent, "r1");
    int64_t lease_before = r1 != NULL ? r1->lease_expires : 0;
    char *renewal = make_grant("k1", signer1, "r1", "app1", agent_now(agent), 600);
    char json[7000];
    snprintf(json, sizeof json, "{\"lease\":{\"grant\":\"%s\"}}", renewal);
    app_control(agent, &first, json, false);
    free(renewal);
    r1 = find(agent, "r1");
    CHECK("a renewal signed with the forgotten k1 is refused", r1 != NULL && r1->lease_expires == lease_before);
    CHECK("... without fetching the document again (it may still list k1)", jwks_requests == 1);
    renewal = make_grant("k2", signer2, "r1", "app1", agent_now(agent), 600);
    snprintf(json, sizeof json, "{\"lease\":{\"grant\":\"%s\"}}", renewal);
    app_control(agent, &first, json, false);
    free(renewal);
    r1 = find(agent, "r1");
    CHECK("a renewal signed with k2 prolongs the lease", r1 != NULL && r1->lease_expires > lease_before);

    /* A document fetched later still lists k1 (a cache in between): it stays forgotten. */
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s,%s,%s]}", key1, key2, key3);
    app other;
    offer(agent, &other, "r2", "app2", "k3", signer2);
    CHECK("an unknown kid k3 fetches the document", jwks_requests == 2 && key_cached(agent, "k3"));
    CHECK("... which does not bring k1 back", !key_cached(agent, "k1"));
    free(other.token);

    /* welcome names a key the device does not know: it is fetched; again within 30 s: not. */
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s,%s]}", key2, key3);
    poll_alive(agent, 31000);
    push_close(signaling, 1006, "");
    poll_a_little(agent);
    jump_to_attempt(agent);
    agent->grant_key_count = 0; /* as after a restart: nothing cached */
    welcome_with(agent, agent_now(agent), "[\"k2\",\"k3\"]");
    CHECK("welcome naming unknown keys: the document is fetched", jwks_requests == 3 && key_cached(agent, "k2") && key_cached(agent, "k3"));
    push_close(signaling, 1006, "");
    poll_a_little(agent);
    jump_to_attempt(agent);
    welcome_with(agent, agent_now(agent), "[\"k4\"]");
    CHECK("another unknown key within 30 s: not fetched", jwks_requests == 3);
    CHECK("... and the keys it does not name are forgotten", agent->grant_key_count == 0);
    push_close(signaling, 1006, "");
    poll_a_little(agent);
    jump_to_attempt(agent);
    welcome_with(agent, agent_now(agent), "[\"k1\",\"k2\"]");
    CHECK("a key named again is no longer forgotten", !grant_key_forgotten(agent, "k1") && !grant_key_forgotten(agent, "k2") && grant_key_forgotten(agent, "k3"));

    /* The JWKS answers 429 with Retry-After 120: no fetch before that, even for an unknown kid. */
    poll_alive(agent, 31000);
    jwks_status = 429;
    jwks_retry_after = 120;
    agent->grant_key_count = 0;
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s,%s]}", key1, key2);
    app third;
    offer(agent, &third, "r3", "app3", "k2", signer2);
    CHECK("JWKS 429: refused for now", jwks_requests == 4 && sent_signal("\"sid\":\"r3\",\"accept\":false") != NULL);
    jwks_status = 200;
    jwks_retry_after = 0;
    poll_alive(agent, 60000);
    app fourth;
    offer(agent, &fourth, "r4", "app4", "k2", signer2);
    CHECK("... 60 s later: still no fetch (Retry-After 120)", jwks_requests == 4);
    poll_alive(agent, 61000);
    app fifth;
    offer(agent, &fifth, "r5", "app5", "k2", signer2);
    CHECK("... after 120 s the document is fetched and the offer accepted", jwks_requests == 5 && sent_signal("\"sid\":\"r5\",\"accept\":true") != NULL);

    /* The document fetched because of a welcome lists keys the welcome left out: they are forgotten too. */
    poll_alive(agent, 31000);
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s,%s,%s]}", key1, key2, key3);
    push_close(signaling, 1006, "");
    poll_a_little(agent);
    jump_to_attempt(agent);
    agent->grant_key_count = 0;
    welcome_with(agent, agent_now(agent), "[\"k3\"]");
    CHECK("welcome [k3]: fetched, k3 learned", jwks_requests == 6 && key_cached(agent, "k3"));
    CHECK("... k1 and k2, which its document still lists, forgotten", !key_cached(agent, "k1") && !key_cached(agent, "k2") && grant_key_forgotten(agent, "k1") && grant_key_forgotten(agent, "k2"));

    cz_agent_destroy(agent);
    free(first.token);
    free(third.token);
    free(fourth.token);
    free(fifth.token);
}

/* ---- tests: RATE_LIMITED (protocol sections 8 and 9) ----------------------------------------------- */

static void test_rate_limited(void)
{
    printf("\n== RATE_LIMITED: connect.request, session.update, lease.request wait retryAfter\n");
    fake_ms = 5000000;
    fake_heap = SIZE_MAX;
    char key1[JWK_SIZE];
    jwk(key1, sizeof key1, "k1", public1);
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s]}", key1);
    jwks_status = 200;
    link_port = 47311;
    cz_agent *agent = new_agent(NULL);
    link_port = 0;
    jump_to_attempt(agent);
    welcome(agent, T0);
    CHECK("the link's port is open", agent->links[0].listen_fd >= 0);

    int client = local_connect(47311);
    poll_a_little(agent);
    CHECK("a connection to the link's port asks for a session", client >= 0 && count_signal("\"connect.request\"") == 1);
    char id[16], message[300];
    sent_id("\"connect.request\"", id, sizeof id);
    snprintf(message, sizeof message, "{\"t\":\"error\",\"re\":\"%s\",\"d\":{\"code\":\"RATE_LIMITED\",\"message\":\"slow down\",\"retryAfter\":20}}", id);
    push_text(signaling, message);
    poll_a_little(agent);
    cz_link_entry *link = &agent->links[0];
    CHECK("connect.request RATE_LIMITED: the connection keeps waiting", link->session == NULL && link->pending[0] >= 0 && agent->state != CZ_STATE_REFUSED);
    poll_alive(agent, 19000);
    CHECK("... no new request within retryAfter", count_signal("\"connect.request\"") == 1);
    poll_alive(agent, 2000);
    CHECK("... asked again after 20 s", count_signal("\"connect.request\"") == 2);

    app cam;
    CHECK("the link's session is established", link_established(agent, &cam, "l1"));
    const char *report = sent_signal("\"sid\":\"l1\",\"state\":\"established\"");
    CHECK("session.update is sent without an id", report != NULL && strstr(report, "\"id\"") == NULL);
    /* session.update has no id: the refusal names only the type. */
    push_text(signaling, "{\"t\":\"error\",\"d\":{\"code\":\"RATE_LIMITED\",\"type\":\"session.update\",\"retryAfter\":15}}");
    poll_a_little(agent);
    poll_alive(agent, 14000);
    CHECK("session.update RATE_LIMITED: not sent again within retryAfter", count_signal("\"sid\":\"l1\",\"state\":\"established\"") == 1);
    poll_alive(agent, 2000);
    CHECK("... sent again after 15 s", count_signal("\"sid\":\"l1\",\"state\":\"established\"") == 2);

    /* The lease (300 s) is renewed after half of it. */
    int guard = 0;
    while (count_signal("\"lease.request\"") == 0 && guard++ < 200) {
        poll_alive(agent, 1000);
    }
    CHECK("the link asks for a lease after half of it", count_signal("\"lease.request\"") == 1);
    sent_id("\"lease.request\"", id, sizeof id);
    snprintf(message, sizeof message, "{\"t\":\"error\",\"re\":\"%s\",\"d\":{\"code\":\"RATE_LIMITED\",\"type\":\"lease.request\",\"retryAfter\":30}}", id);
    push_text(signaling, message);
    poll_a_little(agent);
    poll_alive(agent, 29000);
    CHECK("lease.request RATE_LIMITED: not asked again within retryAfter", count_signal("\"lease.request\"") == 1);
    CHECK("... and the session runs on", find(agent, "l1") != NULL && !find(agent, "l1")->ended);
    poll_alive(agent, 2000);
    CHECK("... asked again after 30 s", count_signal("\"lease.request\"") == 2);

    /* connect.request refused by type alone (no re): every link waits. */
    session_end(find(agent, "l1"), "SESSION_CLOSED", true);
    poll_a_little(agent);
    push_text(signaling, "{\"t\":\"error\",\"d\":{\"code\":\"RATE_LIMITED\",\"type\":\"connect.request\",\"retryAfter\":25}}");
    poll_a_little(agent);
    int requests = count_signal("\"connect.request\"");
    int again = local_connect(47311);
    poll_alive(agent, 24000);
    CHECK("connect.request RATE_LIMITED by type: a new connection waits", count_signal("\"connect.request\"") == requests && agent->links[0].pending[0] >= 0);
    poll_alive(agent, 2000);
    CHECK("... and asks after 25 s", count_signal("\"connect.request\"") == requests + 1);
    close(again);

    cz_agent_destroy(agent);
    close(client);
    free(cam.token);
}

/* ---- tests: losing signaling with sessions running (protocol section 8) ------------------------------ */

static void test_signal_drop(void)
{
    printf("\n== signaling lost and back: sessions run on, the link renews on the new connection\n");
    fake_ms = 9000000;
    fake_heap = SIZE_MAX;
    char key1[JWK_SIZE];
    jwk(key1, sizeof key1, "k1", public1);
    snprintf(jwks_document, sizeof jwks_document, "{\"keys\":[%s]}", key1);
    jwks_status = 200;
    link_port = 47312;
    cz_agent *agent = new_agent(NULL);
    link_port = 0;
    jump_to_attempt(agent);
    welcome(agent, T0);

    int client = local_connect(47312);
    poll_a_little(agent);
    app cam, caller;
    CHECK("the link's session is established", link_established(agent, &cam, "l2"));
    offer(agent, &caller, "d2", "app1", "k1", signer1);
    CHECK("a session to this device", app_handshake(agent, &caller, the_key));
    app_bind(agent, &caller);
    CHECK("... established", find(agent, "d2") != NULL && find(agent, "d2")->established);

    /* The link asks for its lease; the connection drops before the answer. */
    int guard = 0;
    while (count_signal("\"lease.request\"") == 0 && guard++ < 200) {
        poll_alive(agent, 1000);
    }
    CHECK("the link asked for a lease", count_signal("\"lease.request\"") == 1);
    char old_id[16];
    sent_id("\"lease.request\"", old_id, sizeof old_id);
    push_close(signaling, 1006, "");
    poll_a_little(agent);
    CHECK("signaling lost", !agent->signal_open);
    CHECK("... the link's session runs on", find(agent, "l2") != NULL && !find(agent, "l2")->ended);
    CHECK("... the session to this device runs on", find(agent, "d2") != NULL && !find(agent, "d2")->ended);

    /* The session to this device still takes its lease renewal over the session while signaling is down. */
    int relay_sent = cam.relay->out_count;
    char json[7000];
    char *renewal = make_grant("k1", signer1, "d2", "app1", agent_now(agent), 300);
    snprintf(json, sizeof json, "{\"lease\":{\"grant\":\"%s\"}}", renewal);
    int64_t device_lease = find(agent, "d2")->lease_expires;
    app_control(agent, &caller, json, false);
    free(renewal);
    CHECK("... and takes its lease renewal meanwhile", find(agent, "d2")->lease_expires > device_lease);

    jump_to_attempt(agent);
    welcome(agent, agent_now(agent));
    CHECK("back online", agent->state == CZ_STATE_ONLINE);
    char new_id[16];
    sent_id("\"lease.request\"", new_id, sizeof new_id);
    CHECK("the link renews at once on the new connection", count_signal("\"lease.request\"") == 1 && sent_signal("\"sid\":\"l2\"") != NULL && strcmp(new_id, old_id) != 0);
    CHECK("... and reports the session there", count_signal("\"sid\":\"l2\",\"state\":\"established\"") == 1);
    CHECK("both sessions run", find(agent, "l2") != NULL && !find(agent, "l2")->ended && find(agent, "d2") != NULL && !find(agent, "d2")->ended);

    /* The answer on the new connection prolongs the lease, and the relay is shown it. */
    cz_session *l2 = find(agent, "l2");
    int64_t link_lease = l2->lease_expires;
    renewal = make_grant("k1", signer1, "l2", "dev1", agent_now(agent), 300);
    int cam_before = cam.relay->out_count;
    char message[8000];
    snprintf(message, sizeof message, "{\"t\":\"lease.grant\",\"re\":\"%s\",\"d\":{\"sid\":\"l2\",\"grant\":\"%s\"}}", new_id, renewal);
    push_text(signaling, message);
    poll_a_little(agent);
    l2 = find(agent, "l2");
    CHECK("lease.grant on the new connection prolongs the link's lease", l2 != NULL && l2->lease_expires > link_lease);
    CHECK("... and goes to the device and the relay", cam.relay->out_count > relay_sent && relay_got(cam.relay, "\"t\":\"lease\""));
    /* The renewal with its hybrid signature does not fit into one mux frame: the device gets it whole, in two. */
    static uint8_t control[CONTROL_SIZE + 4];
    static char expected[CONTROL_SIZE];
    size_t control_size = peer_control_bytes(&cam, cam_before, control, sizeof control);
    int expected_size = snprintf(expected, sizeof expected, "{\"lease\":{\"grant\":\"%s\"}}", renewal);
    CHECK("... the device reads the whole renewal from the control stream", control_size == (size_t)expected_size + 4 && get32(control) == (uint32_t)expected_size
                                                                                && memcmp(control + 4, expected, (size_t)expected_size) == 0);

    /* A request of the link lost with the connection: the waiting connection stays for the next one. */
    session_end(find(agent, "l2"), "SESSION_CLOSED", true);
    poll_a_little(agent);
    CHECK("the link's session ended", find(agent, "l2") == NULL);
    free(renewal);
    int second = local_connect(47312);
    poll_a_little(agent);
    CHECK("a new connection asks again", count_signal("\"connect.request\"") >= 1 && agent->links[0].session != NULL);
    push_close(signaling, 1006, "");
    poll_a_little(agent);
    CHECK("lost with the request: the connection still waits", agent->links[0].session == NULL && agent->links[0].pending[0] >= 0);
    jump_to_attempt(agent);
    welcome(agent, agent_now(agent));
    CHECK("... and is asked for on the new connection", count_signal("\"connect.request\"") == 1 && agent->links[0].session != NULL);

    /* Revocation still ends sessions at once. */
    push_text(signaling, "{\"t\":\"revoke\",\"d\":{\"reason\":\"SESSION_REVOKED\"}}");
    poll_a_little(agent);
    CHECK("revoke ends the sessions", find(agent, "d2") == NULL && agent->links[0].session == NULL);

    cz_agent_destroy(agent);
    close(client);
    close(second);
    free(cam.token);
    free(caller.token);
}

int main(void)
{
    fake_clock = &fake_ms;
    uECC_set_rng(rng_for_uecc);
    uECC_make_key(public1, signer1, uECC_secp256r1());
    uECC_make_key(public2, signer2, uECC_secp256r1());
    if (test_mldsa44_keypair(ml_public1, ml_signer1) != 0 || test_mldsa44_keypair(ml_public2, ml_signer2) != 0) {
        return 1;
    }
    cz_random(the_key, sizeof the_key);
    cz_random(wrong_key, sizeof wrong_key);
    snprintf(login_ok, sizeof login_ok, "{\"endpointId\":\"dev1\",\"accessToken\":\"token-1\",\"expiresIn\":900}");

    printf("sizeof(cz_session) = %u, sizeof(cz_agent) = %u, SESSION_SLOTS = %d\n", (unsigned)sizeof(cz_session), (unsigned)sizeof(cz_agent), SESSION_SLOTS);
    test_backoff();
    test_sessions();
    test_replace_when_full();
    test_key_rotation();
    test_rate_limited();
    test_signal_drop();
    printf("\n%d checks, %d failed\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
