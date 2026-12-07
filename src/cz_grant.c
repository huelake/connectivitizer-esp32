/*
 * Session grants (protocol section 2): the control plane's signed statement that one initiator
 * may open one session to this device. The device acts on a grant because its signature checks
 * out, not because of the connection it arrived on. The signature is hybrid (JWS alg
 * "ML-DSA-44+ES256"): an ML-DSA-44 signature, verified with mldsa-native (vendor/mldsa_native.c),
 * followed by an ECDSA P-256 signature over SHA-256, verified with micro-ecc (vendor/uECC.c). Both
 * must verify, so a grant stays unforgeable as long as either algorithm holds.
 */
#include "cz_internal.h"

#include "vendor/mldsa_native.h"
#include "vendor/uECC.h"

#define CLOCK_SKEW_SECONDS 30
/* A grant is about 4,200 characters, 3,312 of them the signature (protocol section 12). */
#define MAX_TOKEN_LENGTH 6144
#define HYBRID_ALGORITHM "ML-DSA-44+ES256"
#define SIGNATURE_SIZE (CZ_MLDSA_SIGNATURE_SIZE + CZ_ES256_SIGNATURE_SIZE)

/* The ML-DSA context string of every token the control plane signs (FIPS 204). */
static const uint8_t jws_context[] = { 'c', 'z', '-', 'j', 'w', 's', '-', 'v', '1' };

/*
 * Decodes a base64url string value straight from the document. Such a value has no escapes; this
 * way the 1,750 characters of an ML-DSA key need no copy. Returns the length, or -1.
 */
static int json_base64(cz_span value, uint8_t *out, size_t capacity)
{
    if (value.length < 2 || value.at[0] != '"' || value.at[value.length - 1] != '"' || memchr(value.at, '\\', value.length) != NULL) {
        return -1;
    }
    return cz_base64_decode(value.at + 1, value.length - 2, out, capacity);
}

static bool member_is(cz_span object, const char *member, const char *expected)
{
    cz_span value;
    char text[24];
    return cz_json_member(object, member, &value) && cz_json_string(value, text, sizeof text) && strcmp(text, expected) == 0;
}

int cz_grant_keys_parse(const char *json, size_t length, cz_grant_key *keys, int capacity)
{
    cz_span document = { json, length };
    cz_span list;
    cz_span jwk;
    size_t cursor = 0;
    int count = 0;
    if (!cz_json_member(document, "keys", &list)) {
        return 0;
    }
    while (count < capacity && cz_json_next(list, &cursor, &jwk)) {
        cz_span value;
        cz_grant_key *key = &keys[count];
        /* Entries of any other type or algorithm are not ours to use (protocol section 11.6). */
        if (!member_is(jwk, "kty", "HYBRID") || !member_is(jwk, "alg", HYBRID_ALGORITHM) || !member_is(jwk, "crv", "P-256")) {
            continue;
        }
        if (!cz_json_member(jwk, "kid", &value) || !cz_json_string(value, key->kid, sizeof key->kid) || key->kid[0] == '\0') {
            continue;
        }
        if (!cz_json_member(jwk, "x", &value) || json_base64(value, key->public_key, 32) != 32
            || !cz_json_member(jwk, "y", &value) || json_base64(value, key->public_key + 32, 32) != 32
            || !cz_json_member(jwk, "pub", &value) || json_base64(value, key->ml_dsa_key, sizeof key->ml_dsa_key) != CZ_MLDSA_PUBLIC_SIZE) {
            continue;
        }
        /* A point that is not on the curve is not a key. */
        if (uECC_valid_public_key(key->public_key, uECC_secp256r1())) {
            count++;
        }
    }
    return count;
}

bool cz_grant_key_id(const char *token, char *kid, size_t capacity)
{
    const char *dot = token != NULL ? strchr(token, '.') : NULL;
    uint8_t header[128];
    if (dot == NULL || dot == token) {
        return false;
    }
    int length = cz_base64_decode(token, (size_t)(dot - token), header, sizeof header);
    if (length <= 0) {
        return false;
    }
    cz_span object = { (const char *)header, (size_t)length };
    cz_span value;
    return cz_json_member(object, "kid", &value) && cz_json_string(value, kid, capacity) && kid[0] != '\0';
}

static bool read_text(cz_span object, const char *member, char *out, size_t capacity)
{
    cz_span value;
    return cz_json_member(object, member, &value) && cz_json_string(value, out, capacity);
}

const char *cz_grant_verify(const char *token, const cz_grant_key *keys, int key_count, int64_t now, bool for_session_start,
                            uint8_t *scratch, size_t scratch_size, cz_grant *out)
{
    static const char invalid[] = "GRANT_INVALID";
    size_t token_length = token != NULL ? strlen(token) : 0;
    const char *first_dot = token_length > 0 ? strchr(token, '.') : NULL;
    const char *last_dot = token_length > 0 ? strrchr(token, '.') : NULL;
    if (token_length == 0 || token_length > MAX_TOKEN_LENGTH || first_dot == NULL || last_dot == first_dot || first_dot == token || last_dot[1] == '\0'
        || scratch_size < token_length) {
        return invalid;
    }

    /* Header: the algorithm is fixed. Accepting whatever the header names is how "alg" attacks work. */
    int header_length = cz_base64_decode(token, (size_t)(first_dot - token), scratch, scratch_size);
    if (header_length <= 0) {
        return invalid;
    }
    cz_span header = { (const char *)scratch, (size_t)header_length };
    char algorithm[sizeof HYBRID_ALGORITHM];
    char kid[24];
    if (!read_text(header, "alg", algorithm, sizeof algorithm) || strcmp(algorithm, HYBRID_ALGORITHM) != 0 || !read_text(header, "kid", kid, sizeof kid)) {
        return invalid;
    }
    const cz_grant_key *key = NULL;
    for (int i = 0; i < key_count; i++) {
        if (strcmp(keys[i].kid, kid) == 0) {
            key = &keys[i];
        }
    }
    if (key == NULL) {
        return invalid;
    }

    /*
     * Both signatures are over "header.payload", exactly as transmitted. The 2,484 bytes of the
     * signature are decoded into the scratch memory (shorter than their base64 text, so shorter than
     * the token), not onto the stack.
     */
    const uint8_t *signing_input = (const uint8_t *)token;
    size_t signing_input_size = (size_t)(last_dot - token);
    uint8_t *signature = scratch;
    uint8_t digest[CZ_SHA256_SIZE];
    if (cz_base64_decode(last_dot + 1, strlen(last_dot + 1), signature, scratch_size) != SIGNATURE_SIZE) {
        return invalid;
    }
    cz_sha256(signing_input, signing_input_size, digest);
    if (!uECC_verify(key->public_key, digest, sizeof digest, signature + CZ_MLDSA_SIGNATURE_SIZE, uECC_secp256r1())) {
        return invalid;
    }
    /* Pure ML-DSA-44 with its context string. Borrows about 9 KB of heap for the moment (vendor/mldsa_native_config.h). */
    if (cz_mldsa44_verify(signature, signing_input, signing_input_size, jws_context, sizeof jws_context, key->ml_dsa_key) != 0) {
        return invalid;
    }

    int payload_length = cz_base64_decode(first_dot + 1, (size_t)(last_dot - first_dot - 1), scratch, scratch_size);
    if (payload_length <= 0) {
        return invalid;
    }
    cz_span payload = { (const char *)scratch, (size_t)payload_length };
    cz_span value;
    cz_span party;
    memset(out, 0, sizeof *out);

    if (!cz_json_member(payload, "aud", &value) || !cz_json_contains(value, "cz-agent")) {
        return invalid;
    }
    if (!read_text(payload, "jti", out->session_id, sizeof out->session_id) || out->session_id[0] == '\0'
        || !read_text(payload, "ws", out->workspace_id, sizeof out->workspace_id)
        || !cz_json_member(payload, "ini", &party) || !read_text(party, "id", out->initiator_id, sizeof out->initiator_id)
        || !cz_json_member(payload, "dev", &party) || !read_text(party, "id", out->device_id, sizeof out->device_id)
        || !cz_json_member(payload, "iat", &value) || !cz_json_int(value, &out->issued_at)
        || !cz_json_member(payload, "exp", &value) || !cz_json_int(value, &out->expires_at)
        || !cz_json_member(payload, "lease", &value) || !cz_json_int(value, &out->lease_seconds)) {
        return invalid;
    }

    if (cz_json_member(payload, "svc", &value)) {
        size_t cursor = 0;
        cz_span name;
        while (out->service_count < CZ_MAX_GRANT_SERVICES && cz_json_next(value, &cursor, &name)) {
            if (cz_json_string(name, out->services[out->service_count], CZ_NAME_SIZE)) {
                out->service_count++;
            }
        }
    }
    if (cz_json_member(payload, "modes", &value)) {
        out->mode_direct = cz_json_contains(value, "direct");
        out->mode_relay = cz_json_contains(value, "e2e-relay");
        out->mode_compatibility = cz_json_contains(value, "compatibility");
    }
    char layer[16] = "";
    if (cz_json_member(payload, "e2e", &value)) {
        cz_json_string(value, layer, sizeof layer);
    }
    out->shared_key = strcmp(layer, "shared-key") == 0;
    if (cz_json_member(payload, "relay", &value) && !cz_json_string(value, out->relay_url, sizeof out->relay_url)) {
        out->relay_url[0] = '\0';
    }

    int64_t deadline = for_session_start ? out->expires_at : out->issued_at + out->lease_seconds;
    if (now > deadline + CLOCK_SKEW_SECONDS || now < out->issued_at - CLOCK_SKEW_SECONDS) {
        return "GRANT_EXPIRED";
    }
    return NULL;
}
