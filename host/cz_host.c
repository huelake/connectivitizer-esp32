/*
 * The library on a PC: the same code that runs on the chip, as a program driven by its
 * environment. It is what the interoperability tests run against the other SDKs, and a way to
 * try the library without hardware.
 *
 *   cz_host selftest [dir]    check the cryptography against published test vectors and those of the
 *                             protocol (dir: docs/protocol/vectors, found by itself in the repository)
 *   cz_host                   run a device:
 *     CZ_API_URL, CZ_DEVICE_KEY, CZ_DEVICE_NAME, CZ_SHARED_KEY
 *     CZ_TARGET               host:port of the local application to expose as CZ_SERVICE (default api)
 *     CZ_DIRECT=none          never attempt a peer-to-peer connection
 *     CZ_LOOPBACK=true        offer 127.0.0.1 (both endpoints on one machine)
 *     CZ_LINK                 device/service=port: that service of another device on a local port of this one
 *     CZ_LINK_KEY             the shared key of that device, when it is not CZ_SHARED_KEY
 *
 * It prints READY once the platform sees the device, and its log after that. A line on stdin, or
 * stdin closing, stops it.
 */
#include "../src/cz_internal.h"
#include "../src/vendor/mlkem_native.h"

#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#include <process.h>
#else
#include <pthread.h>
#endif

static void log_line(const char *line, void *user)
{
    (void)user;
    printf("%s\n", line);
    fflush(stdout);
}

static cz_agent *running;

#if defined(_WIN32)
static unsigned __stdcall watch_stdin(void *argument)
#else
static void *watch_stdin(void *argument)
#endif
{
    (void)argument;
    (void)getchar(); /* returns on a line and when stdin closes */
    if (running != NULL) {
        cz_agent_stop(running);
    }
    return 0;
}

/* ---- Self test ---------------------------------------------------------------------------- */

static int failures;

static void from_hex(const char *hex, uint8_t *out)
{
    for (size_t i = 0; hex[2 * i] != '\0'; i++) {
        unsigned value;
        sscanf(hex + 2 * i, "%2x", &value);
        out[i] = (uint8_t)value;
    }
}

static void expect_hex(const char *what, const uint8_t *actual, size_t size, const char *expected)
{
    char *text = (char *)malloc(2 * size + 1);
    cz_hex(actual, size, text);
    if (strcmp(text, expected) != 0) {
        printf("FAIL %s\n  expected %s\n  actual   %s\n", what, expected, text);
        failures++;
    } else {
        printf("ok   %s\n", what);
    }
    free(text);
}

static void expect(const char *what, bool condition)
{
    printf("%s %s\n", condition ? "ok  " : "FAIL", what);
    if (!condition) {
        failures++;
    }
}

/* A file of docs/protocol/vectors, terminated; NULL when it cannot be read. */
static char *read_vector_file(const char *folder, const char *name, size_t *length)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);
    char *text = size > 0 ? (char *)malloc((size_t)size + 1) : NULL;
    if (text != NULL && fread(text, 1, (size_t)size, file) != (size_t)size) {
        free(text);
        text = NULL;
    }
    fclose(file);
    if (text != NULL) {
        text[size] = '\0';
        *length = (size_t)size;
    }
    return text;
}

/* A string member of a vector, copied (and freed by the caller); NULL when absent. */
static char *vector_text(cz_span object, const char *member)
{
    cz_span value;
    if (!cz_json_member(object, member, &value)) {
        return NULL;
    }
    char *text = (char *)malloc(value.length + 1);
    if (text != NULL && !cz_json_string(value, text, value.length + 1)) {
        free(text);
        text = NULL;
    }
    return text;
}

/* A hex member of a vector, decoded into memory the caller frees; *size its length. */
static uint8_t *vector_bytes(cz_span object, const char *member, size_t *size)
{
    char *hex = vector_text(object, member);
    size_t length = hex != NULL ? strlen(hex) / 2 : 0;
    uint8_t *bytes = (uint8_t *)malloc(length + 1);
    if (hex != NULL) {
        from_hex(hex, bytes);
    }
    free(hex);
    *size = length;
    return bytes;
}

/* docs/protocol/vectors/noise-nnpsk0-hfs.json: the shared-key handshake, byte for byte as the other SDKs. */
static void noise_vectors(const char *folder)
{
    size_t length = 0;
    char *json = read_vector_file(folder, "noise-nnpsk0-hfs.json", &length);
    expect("noise-nnpsk0-hfs.json is readable", json != NULL);
    if (json == NULL) {
        return;
    }
    cz_span document = { json, length };
    cz_span vector;
    cz_json_member(document, "handshake", &vector);
    size_t prologue_size, key_size, size, payload1_size, payload2_size, message1_size, message2_size;
    uint8_t *prologue = vector_bytes(vector, "prologue", &prologue_size);
    uint8_t *key = vector_bytes(vector, "psk", &key_size);
    uint8_t *initiator_private = vector_bytes(vector, "initiatorEphemeral", &size);
    uint8_t *kem_seed = vector_bytes(vector, "initiatorKemSeed", &size);
    uint8_t *responder_private = vector_bytes(vector, "responderEphemeral", &size);
    uint8_t *kem_random = vector_bytes(vector, "responderKemRandom", &size);
    uint8_t *payload1 = vector_bytes(vector, "payload1", &payload1_size);
    uint8_t *payload2 = vector_bytes(vector, "payload2", &payload2_size);
    char *expected1 = vector_text(vector, "message1");
    char *expected2 = vector_text(vector, "message2");
    char *initiator_key = vector_text(vector, "initiatorToResponderKey");
    char *responder_key = vector_text(vector, "responderToInitiatorKey");
    message1_size = CZ_HANDSHAKE_FIRST_SIZE + payload1_size;
    message2_size = CZ_HANDSHAKE_SECOND_SIZE + payload2_size;
    expect("noise: message sizes as the vector's", expected1 != NULL && strlen(expected1) == 2 * message1_size && expected2 != NULL
                                                         && strlen(expected2) == 2 * message2_size);

    /* The states are on the heap, as in the agent. */
    cz_noise_handshake *initiator = (cz_noise_handshake *)malloc(sizeof *initiator);
    cz_noise_handshake *responder = (cz_noise_handshake *)malloc(sizeof *responder);
    cz_noise_transport initiator_keys, responder_keys;
    uint8_t *message1 = (uint8_t *)malloc(message1_size);
    uint8_t *message2 = (uint8_t *)malloc(message2_size);
    uint8_t *copy = (uint8_t *)malloc(message2_size);
    uint8_t received[64];
    expect("noise: initiator writes message 1",
           cz_noise_initiate(initiator, prologue, prologue_size, key, initiator_private, kem_seed, payload1, payload1_size, message1));
    expect_hex("noise message 1", message1, message1_size, expected1);

    uint8_t wrong_key[32];
    memset(wrong_key, 7, sizeof wrong_key);
    expect("noise: another key is refused", !cz_noise_respond_begin(responder, prologue, prologue_size, wrong_key, message1, message1_size, received));
    expect("noise: another prologue is refused", !cz_noise_respond_begin(responder, prologue, prologue_size - 1, key, message1, message1_size, received));
    message1[100] ^= 1;
    expect("noise: an altered ML-KEM key is refused", !cz_noise_respond_begin(responder, prologue, prologue_size, key, message1, message1_size, received));
    message1[100] ^= 1;
    expect("noise: the right key is accepted", cz_noise_respond_begin(responder, prologue, prologue_size, key, message1, message1_size, received));
    expect("noise: payload 1 arrives", memcmp(received, payload1, payload1_size) == 0);
    expect("noise: responder writes message 2",
           cz_noise_respond_finish(responder, responder_private, kem_random, payload2, payload2_size, message2, &responder_keys));
    expect_hex("noise message 2", message2, message2_size, expected2);

    /* An answer altered on the way is refused: the tag of the encrypted ML-KEM ciphertext does not verify. */
    cz_noise_handshake *spare = (cz_noise_handshake *)malloc(sizeof *spare);
    cz_noise_transport spare_keys;
    memcpy(spare, initiator, sizeof *spare);
    memcpy(copy, message2, message2_size);
    copy[CZ_KEY_SIZE + 10] ^= 1;
    expect("noise: an altered answer is refused", !cz_noise_initiate_finish(spare, copy, message2_size, received, &spare_keys));
    free(spare);

    expect("noise: initiator reads message 2", cz_noise_initiate_finish(initiator, message2, message2_size, received, &initiator_keys));
    expect("noise: payload 2 arrives", memcmp(received, payload2, payload2_size) == 0);
    expect_hex("noise: initiator-to-responder key", initiator_keys.send_key, 32, initiator_key);
    expect_hex("noise: responder-to-initiator key", initiator_keys.receive_key, 32, responder_key);
    expect("noise: both ends hold the same keys", memcmp(initiator_keys.send_key, responder_keys.receive_key, 32) == 0
                                                      && memcmp(initiator_keys.receive_key, responder_keys.send_key, 32) == 0);

    /* The transport messages of the vector: each direction counts its own messages from zero. */
    cz_span list;
    cz_span entry;
    size_t cursor = 0;
    int number = 0;
    cz_json_member(document, "transport", &list);
    while (cz_json_next(list, &cursor, &entry)) {
        char *direction = vector_text(entry, "direction");
        char *ciphertext = vector_text(entry, "ciphertext");
        size_t plaintext_size;
        uint8_t *plaintext = vector_bytes(entry, "plaintext", &plaintext_size);
        bool from_initiator = direction != NULL && strcmp(direction, "initiator") == 0;
        uint8_t buffer[256];
        char what[64];
        memcpy(buffer, plaintext, plaintext_size);
        cz_noise_encrypt(from_initiator ? &initiator_keys : &responder_keys, buffer, plaintext_size);
        snprintf(what, sizeof what, "noise transport %d (%s)", ++number, direction);
        expect_hex(what, buffer, plaintext_size + CZ_TAG_SIZE, ciphertext);
        snprintf(what, sizeof what, "noise transport %d is decrypted", number);
        expect(what, cz_noise_decrypt(from_initiator ? &responder_keys : &initiator_keys, buffer, plaintext_size + CZ_TAG_SIZE)
                         && memcmp(buffer, plaintext, plaintext_size) == 0);
        free(direction);
        free(ciphertext);
        free(plaintext);
    }
    expect("noise: four transport messages", number == 4);
    uint8_t buffer[64] = "altered";
    cz_noise_encrypt(&responder_keys, buffer, 7);
    buffer[3] ^= 1;
    expect("noise: an altered message is refused", !cz_noise_decrypt(&initiator_keys, buffer, 7 + CZ_TAG_SIZE));

    /* The prologue of a session: what the agent passes for a session id and a grant. */
    cz_span section;
    cz_json_member(document, "prologue", &section);
    char *session_id = vector_text(section, "sessionId");
    char *grant_token = vector_text(section, "grantToken");
    char *grant_hash = vector_text(section, "grantHash");
    size_t bytes_size;
    uint8_t *bytes = vector_bytes(section, "bytes", &bytes_size);
    uint8_t digest[32];
    char hash[65];
    char text[256];
    cz_sha256(grant_token, strlen(grant_token), digest);
    cz_hex(digest, 32, hash);
    expect("noise: the prologue's grant hash", strcmp(hash, grant_hash) == 0);
    int text_size = snprintf(text, sizeof text, "cz-e2e-shared-key/2|%s|%s", session_id, hash);
    expect("noise: the prologue", (size_t)text_size == bytes_size && memcmp(text, bytes, bytes_size) == 0);

    /* FIPS 203, section 7.2: an encapsulation key with coefficients of q or more is refused. */
    uint8_t *bad_key = (uint8_t *)malloc(CZ_KEM_PUBLIC_SIZE);
    uint8_t *ciphertext = (uint8_t *)malloc(CZ_KEM_CIPHERTEXT_SIZE);
    memset(bad_key, 0xff, CZ_KEM_PUBLIC_SIZE);
    expect("ml-kem: an invalid encapsulation key is refused", cz_mlkem768_enc_derand(ciphertext, digest, bad_key, kem_random) != 0);

    free(bad_key);
    free(ciphertext);
    free(session_id);
    free(grant_token);
    free(grant_hash);
    free(bytes);
    free(initiator);
    free(responder);
    free(message1);
    free(message2);
    free(copy);
    free(prologue);
    free(key);
    free(initiator_private);
    free(kem_seed);
    free(responder_private);
    free(kem_random);
    free(payload1);
    free(payload2);
    free(expected1);
    free(expected2);
    free(initiator_key);
    free(responder_key);
    free(json);
}

/* docs/protocol/vectors/grants.json: hybrid signatures (ML-DSA-44 and ES256), audience and time. */
static void grant_vectors(const char *folder)
{
    size_t length = 0;
    char *json = read_vector_file(folder, "grants.json", &length);
    expect("grants.json is readable", json != NULL);
    if (json == NULL) {
        return;
    }
    cz_span document = { json, length };
    cz_span value;
    int64_t now = 0;
    cz_json_member(document, "now", &value);
    cz_json_int(value, &now);

    cz_span jwks;
    cz_grant_key *keys = (cz_grant_key *)calloc(CZ_MAX_GRANT_KEYS, sizeof *keys);
    cz_json_member(document, "jwks", &jwks);
    int key_count = cz_grant_keys_parse(jwks.at, jwks.length, keys, CZ_MAX_GRANT_KEYS);
    expect("grants: the JWKS key is read", key_count == 1 && strcmp(keys[0].kid, "grant-2026-01") == 0);
    const char *classical = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"old\",\"x\":\"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y\","
                            "\"y\":\"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk\"}]}";
    cz_grant_key ignored;
    expect("grants: a key without ML-DSA is ignored", cz_grant_keys_parse(classical, strlen(classical), &ignored, 1) == 0);

    uint8_t *scratch = (uint8_t *)malloc(8192);
    cz_span cases;
    cz_span entry;
    size_t cursor = 0;
    int count = 0;
    cz_json_member(document, "cases", &cases);
    while (cz_json_next(cases, &cursor, &entry)) {
        char *name = vector_text(entry, "name");
        char *token = vector_text(entry, "token");
        const char *windows[2] = { "atSessionStart", "duringLease" };
        for (int i = 0; i < 2; i++) {
            char *wanted = vector_text(entry, windows[i]);
            cz_grant grant;
            const char *result = cz_grant_verify(token, keys, key_count, now, i == 0, scratch, 8192, &grant);
            char what[96];
            snprintf(what, sizeof what, "grant %s, %s: %s", name, windows[i], wanted);
            expect(what, strcmp(wanted, "valid") == 0 ? result == NULL : result != NULL && strcmp(result, wanted) == 0);
            if (count == 0 && i == 0 && result == NULL) {
                expect("grant valid: its claims", strcmp(grant.session_id, "6f1c2a9e0b3d4c5e8f7a6b5c4d3e2f10") == 0 && strcmp(grant.device_id, "dev_01") == 0
                                                      && grant.shared_key && grant.lease_seconds == 600);
            }
            free(wanted);
        }
        count++;
        free(name);
        free(token);
    }
    expect("grants: eight cases", count == 8);

    cz_span section;
    cz_json_member(document, "hash", &section);
    char *token = vector_text(section, "token");
    char *wanted = vector_text(section, "sha256");
    uint8_t digest[32];
    cz_sha256(token, strlen(token), digest);
    expect_hex("grant hash", digest, 32, wanted);
    free(token);
    free(wanted);
    free(scratch);
    free(keys);
    free(json);
}

/* Where docs/protocol/vectors is when cz_host runs from host/ or host/build/ of the repository. */
static const char *find_vectors(void)
{
    static const char *candidates[] = { "../../../docs/protocol/vectors", "../../../../docs/protocol/vectors", "docs/protocol/vectors" };
    for (size_t i = 0; i < sizeof candidates / sizeof candidates[0]; i++) {
        char path[256];
        snprintf(path, sizeof path, "%s/grants.json", candidates[i]);
        FILE *file = fopen(path, "rb");
        if (file != NULL) {
            fclose(file);
            return candidates[i];
        }
    }
    return candidates[0];
}

static int selftest(const char *vectors)
{
    uint8_t digest[32];
    if (vectors == NULL) {
        vectors = find_vectors();
    }
    printf("test vectors from %s\n", vectors);

    /* SHA-256 and HMAC: FIPS 180-4 and RFC 4231. */
    cz_sha256("abc", 3, digest);
    expect_hex("sha256(abc)", digest, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    cz_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, digest);
    expect_hex("sha256(two blocks)", digest, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    uint8_t hmac_key[20];
    memset(hmac_key, 0x0b, sizeof hmac_key);
    cz_hmac_sha256(hmac_key, sizeof hmac_key, "Hi There", 8, digest);
    expect_hex("hmac-sha256 (RFC 4231 case 1)", digest, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    noise_vectors(vectors);
    grant_vectors(vectors);

    /* Encodings and JSON. */
    uint8_t decoded[40];
    expect("base64url decode", cz_base64_decode("aGVsbG8gd29ybGQ", 15, decoded, sizeof decoded) == 11 && memcmp(decoded, "hello world", 11) == 0);
    expect("base64 decode with padding", cz_base64_decode("aGVsbG8=", 8, decoded, sizeof decoded) == 5);
    expect("base64 refuses other text", cz_base64_decode("not base64!", 11, decoded, sizeof decoded) < 0);
    char encoded[40];
    expect("base64 encode", cz_base64_encode((const uint8_t *)"hello", 5, encoded, sizeof encoded) == 8 && strcmp(encoded, "aGVsbG8=") == 0);
    uint8_t shared[32];
    expect("shared key: text form", cz_shared_key_parse("czs_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", shared) && shared[31] == 31);
    expect("shared key: another prefix is refused", !cz_shared_key_parse("czk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", shared));

    const char *json = "{\"t\":\"connect.offer\",\"d\":{\"sid\":\"abc\",\"n\":-12,\"ok\":true,\"peer\":{\"name\":\"Example \\\"app\\\" \\u00e4\",\"caps\":[\"a\",\"path.udp-kcp\"]},\"empty\":[]}}";
    cz_span document = { json, strlen(json) };
    cz_span data, value, peer;
    char text[64];
    int64_t number = 0;
    bool flag = false;
    expect("json: nested members", cz_json_member(document, "d", &data) && cz_json_member(data, "peer", &peer)
                                       && cz_json_member(peer, "name", &value) && cz_json_string(value, text, sizeof text) && strcmp(text, "Example \"app\" \xc3\xa4") == 0);
    expect("json: numbers and booleans", cz_json_member(data, "n", &value) && cz_json_int(value, &number) && number == -12
                                             && cz_json_member(data, "ok", &value) && cz_json_bool(value, &flag) && flag);
    expect("json: arrays", cz_json_member(peer, "caps", &value) && cz_json_contains(value, "path.udp-kcp") && !cz_json_contains(value, "path.tcp")
                               && cz_json_member(data, "empty", &value) && !cz_json_contains(value, "a"));
    expect("json: absent members and broken text", !cz_json_member(data, "nothing", &value) && !cz_json_member((cz_span){ "{\"a\":", 5 }, "a", &value));
    expect("json: a string that does not fit is refused", cz_json_member(peer, "name", &value) && !cz_json_string(value, text, 5));
    expect("json: quoting", cz_json_quote(text, sizeof text, "a\"b\\c\n") > 0 && strcmp(text, "\"a\\\"b\\\\c\\u000a\"") == 0);

    cz_url url;
    expect("url: with port and path", cz_url_parse("http://127.0.0.1:9021/api/connectivitizer/", &url) && !url.secure && url.port == 9021
                                          && strcmp(url.host, "127.0.0.1") == 0 && strcmp(url.path, "/api/connectivitizer") == 0);
    expect("url: defaults", cz_url_parse("wss://relay.example.com", &url) && url.secure && url.port == 443 && strcmp(url.path, "/") == 0);
    expect("url: other schemes are refused", !cz_url_parse("ftp://example.com", &url));

    printf(failures == 0 ? "\nall checks passed\n" : "\n%d check(s) FAILED\n", failures);
    return failures == 0 ? 0 : 1;
}

/* ---- Device ------------------------------------------------------------------------------- */

static const char *env(const char *name, const char *fallback)
{
    const char *value = getenv(name);
    return value != NULL && value[0] != '\0' ? value : fallback;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "selftest") == 0) {
        return selftest(argc > 2 ? argv[2] : NULL);
    }

    char host[64] = "127.0.0.1";
    const char *target = env("CZ_TARGET", NULL);
    const char *colon = target != NULL ? strrchr(target, ':') : NULL;
    if (colon == NULL || (size_t)(colon - target) >= sizeof host) {
        fprintf(stderr, "CZ_TARGET must be host:port\n");
        return 64;
    }
    memcpy(host, target, (size_t)(colon - target));
    host[colon - target] = '\0';

    cz_config config;
    memset(&config, 0, sizeof config);
    config.api_url = env("CZ_API_URL", NULL);
    config.device_key = env("CZ_DEVICE_KEY", NULL);
    config.name = env("CZ_DEVICE_NAME", NULL);
    config.shared_keys[0] = env("CZ_SHARED_KEY", NULL);
    config.services[0].name = env("CZ_SERVICE", "api");
    config.services[0].host = host;
    config.services[0].port = (uint16_t)atoi(colon + 1);
    config.services[0].protocol = "http";
    config.disable_peer_to_peer = strcmp(env("CZ_DIRECT", ""), "none") == 0;
    config.include_loopback = strcmp(env("CZ_LOOPBACK", ""), "true") == 0;
    config.log = log_line;

    /* CZ_LINK=<device>/<service>=<port>: that service of another device on a local port of this one. */
    char link_device[64] = "";
    char link_service[64] = "";
    const char *link = env("CZ_LINK", NULL);
    if (link != NULL) {
        const char *slash = strchr(link, '/');
        const char *equals = slash != NULL ? strchr(slash, '=') : NULL;
        if (equals == NULL || (size_t)(slash - link) >= sizeof link_device || (size_t)(equals - slash - 1) >= sizeof link_service) {
            fprintf(stderr, "CZ_LINK must be device/service=port\n");
            return 64;
        }
        memcpy(link_device, link, (size_t)(slash - link));
        memcpy(link_service, slash + 1, (size_t)(equals - slash - 1));
        config.links[0].device = link_device;
        config.links[0].service = link_service;
        config.links[0].local_port = (uint16_t)atoi(equals + 1);
        config.links[0].shared_key = env("CZ_LINK_KEY", NULL);
    }

    cz_agent *agent = cz_agent_create(&config);
    if (agent == NULL) {
        return 64;
    }
    running = agent;
#if defined(_WIN32)
    _beginthreadex(NULL, 0, watch_stdin, NULL, 0, NULL);
#else
    pthread_t watcher;
    pthread_create(&watcher, NULL, watch_stdin, NULL);
#endif

    bool announced = false;
    cz_status status;
    for (;;) {
        cz_agent_poll(agent, 50);
        cz_agent_get_status(agent, &status);
        if (!announced && status.state == CZ_STATE_ONLINE) {
            announced = true;
            printf("READY\n");
            fflush(stdout);
        }
        if (status.state == CZ_STATE_REFUSED) {
            printf("STOPPED %s\n", status.last_error);
            fflush(stdout);
            return 2;
        }
        /* cz_agent_stop was called from the stdin watcher. */
        if (cz_agent_stopping(agent)) {
            break;
        }
    }
    cz_agent_destroy(agent);
    return 0;
}
