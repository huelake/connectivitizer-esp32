/*
 * The end-to-end layer for endpoints that share a key (protocol section 4a): the Noise handshake
 * NNpsk0 with the hybrid forward secrecy extension (Noise HFS), as revision 34 of the Noise
 * specification and the HFS extension define it: X25519 and ML-KEM-768 together, ChaCha20-Poly1305
 * and SHA-256.
 *
 *     initiator -> device :  psk, e, e1
 *     device -> initiator :  e, ee, ekem1
 *
 * Every session agrees on fresh keys from both X25519 and ML-KEM, so recorded traffic stays
 * unreadable even if the shared key leaks later, unless both are broken - also by a quantum computer.
 *
 * X25519 and ChaCha20-Poly1305 come from Monocypher (vendor/monocypher.c), ML-KEM-768 from
 * mlkem-native (vendor/mlkem_native.c), SHA-256 from cz_util.c. The code is checked against the
 * protocol's test vector (docs/protocol/vectors/noise-nnpsk0-hfs.json, cz_host selftest).
 */
#include "cz_internal.h"

#include "vendor/mlkem_native.h"
#include "vendor/monocypher.h"

static const char protocol_name[] = "Noise_NNpsk0+hfs_25519+MLKEM768_ChaChaPoly_SHA256";

bool cz_shared_key_parse(const char *text, uint8_t key[CZ_KEY_SIZE])
{
    uint8_t decoded[CZ_KEY_SIZE + 1];
    if (text == NULL || strncmp(text, "czs_", 4) != 0 || strlen(text) != 4 + 43) {
        return false;
    }
    if (cz_base64_decode(text + 4, 43, decoded, sizeof decoded) != CZ_KEY_SIZE) {
        return false;
    }
    memcpy(key, decoded, CZ_KEY_SIZE);
    crypto_wipe(decoded, sizeof decoded);
    return true;
}

/* ChaCha20-Poly1305 with the nonce Noise prescribes: four zero bytes, then the counter, little-endian. */
static void make_nonce(uint8_t nonce[12], uint64_t counter)
{
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) {
        nonce[4 + i] = (uint8_t)(counter >> (8 * i));
    }
}

/* Encrypts in place and writes the tag behind the text. */
static void aead_encrypt(const uint8_t key[32], uint64_t counter, const uint8_t *ad, size_t ad_size, uint8_t *data, size_t size)
{
    uint8_t nonce[12];
    crypto_aead_ctx ctx;
    make_nonce(nonce, counter);
    crypto_aead_init_ietf(&ctx, key, nonce);
    crypto_aead_write(&ctx, data, data + size, ad, ad_size, data, size);
    crypto_wipe(&ctx, sizeof ctx);
}

/*
 * Decrypts `size` bytes from `in` to `out` (which may be `in`) and checks `tag`. On a mismatch
 * nothing is written: Monocypher checks the tag first.
 */
static bool aead_decrypt(const uint8_t key[32], uint64_t counter, const uint8_t *ad, size_t ad_size, const uint8_t *in, size_t size,
                         const uint8_t tag[CZ_TAG_SIZE], uint8_t *out)
{
    uint8_t nonce[12];
    crypto_aead_ctx ctx;
    make_nonce(nonce, counter);
    crypto_aead_init_ietf(&ctx, key, nonce);
    int result = crypto_aead_read(&ctx, out, tag, ad, ad_size, in, size);
    crypto_wipe(&ctx, sizeof ctx);
    return result == 0;
}

static void mix_hash(cz_noise_handshake *hs, const uint8_t *data, size_t size)
{
    cz_sha256_ctx ctx;
    cz_sha256_init(&ctx);
    cz_sha256_update(&ctx, hs->hash, 32);
    cz_sha256_update(&ctx, data, size);
    cz_sha256_final(&ctx, hs->hash);
}

/* One output block of the HKDF that Noise defines: HMAC(key, previous block || counter). */
static void expand(const uint8_t temp[32], const uint8_t *previous, size_t previous_size, uint8_t counter, uint8_t out[32])
{
    uint8_t input[33];
    if (previous_size > 0) {
        memcpy(input, previous, previous_size);
    }
    input[previous_size] = counter;
    cz_hmac_sha256(temp, 32, input, previous_size + 1, out);
}

static void mix_key(cz_noise_handshake *hs, const uint8_t *material, size_t size)
{
    uint8_t temp[32];
    uint8_t first[32];
    cz_hmac_sha256(hs->chaining_key, 32, material, size, temp);
    expand(temp, NULL, 0, 1, first);
    expand(temp, first, 32, 2, hs->key);
    memcpy(hs->chaining_key, first, 32);
    hs->counter = 0;
    crypto_wipe(temp, sizeof temp);
}

static void mix_key_and_hash(cz_noise_handshake *hs, const uint8_t *material, size_t size)
{
    uint8_t temp[32];
    uint8_t first[32];
    uint8_t second[32];
    cz_hmac_sha256(hs->chaining_key, 32, material, size, temp);
    expand(temp, NULL, 0, 1, first);
    expand(temp, first, 32, 2, second);
    expand(temp, second, 32, 3, hs->key);
    memcpy(hs->chaining_key, first, 32);
    mix_hash(hs, second, 32);
    hs->counter = 0;
    crypto_wipe(temp, sizeof temp);
}

static void begin(cz_noise_handshake *hs, const uint8_t *prologue, size_t prologue_size, const uint8_t key[CZ_KEY_SIZE])
{
    /* The protocol name is longer than a hash, so the initial hash is the hash of the name. */
    cz_sha256(protocol_name, sizeof protocol_name - 1, hs->hash);
    memcpy(hs->chaining_key, hs->hash, 32);
    mix_hash(hs, prologue, prologue_size);
    mix_key_and_hash(hs, key, CZ_KEY_SIZE);
}

/* Writes `size` plaintext bytes at `out` encrypted, followed by the tag, and mixes both into the hash. */
static void encrypt_and_hash(cz_noise_handshake *hs, const uint8_t *plaintext, size_t size, uint8_t *out)
{
    if (size > 0) {
        memmove(out, plaintext, size);
    }
    aead_encrypt(hs->key, hs->counter++, hs->hash, 32, out, size);
    mix_hash(hs, out, size + CZ_TAG_SIZE);
}

/*
 * `ciphertext` holds `size` bytes including the tag. The plaintext (size - 16 bytes) goes to `out`,
 * which may be `ciphertext` itself. With `out` NULL a plaintext of at most 64 bytes is checked and
 * dropped (handshake payloads are empty in this protocol).
 */
static bool decrypt_and_hash(cz_noise_handshake *hs, const uint8_t *ciphertext, size_t size, uint8_t *out)
{
    uint8_t dropped[64];
    uint8_t previous_hash[32];
    uint8_t tag[CZ_TAG_SIZE];
    if (size < CZ_TAG_SIZE || (out == NULL && size - CZ_TAG_SIZE > sizeof dropped)) {
        return false;
    }
    size_t text_size = size - CZ_TAG_SIZE;
    /* The hash takes in the ciphertext, which decrypting in place overwrites; the tag is checked against the hash before. */
    memcpy(previous_hash, hs->hash, 32);
    memcpy(tag, ciphertext + text_size, CZ_TAG_SIZE);
    mix_hash(hs, ciphertext, size);
    return aead_decrypt(hs->key, hs->counter++, previous_hash, 32, ciphertext, text_size, tag, out != NULL ? out : dropped);
}

/* X25519; false when the peer sent a point of small order, which forces a known result. */
static bool agree(const uint8_t private_key[32], const uint8_t remote_public[32], uint8_t shared[32])
{
    static const uint8_t zero[32] = { 0 };
    crypto_x25519(shared, private_key, remote_public);
    return !cz_equal(shared, zero, 32);
}

static void split(const cz_noise_handshake *hs, uint8_t initiator_key[32], uint8_t responder_key[32])
{
    uint8_t temp[32];
    cz_hmac_sha256(hs->chaining_key, 32, NULL, 0, temp);
    expand(temp, NULL, 0, 1, initiator_key);
    expand(temp, initiator_key, 32, 2, responder_key);
    crypto_wipe(temp, sizeof temp);
}

/* An `e` token: the public key goes into the hash and, because of the psk, into the keys as well. */
static void mix_ephemeral(cz_noise_handshake *hs, const uint8_t public_key[CZ_KEY_SIZE])
{
    mix_hash(hs, public_key, CZ_KEY_SIZE);
    mix_key(hs, public_key, CZ_KEY_SIZE);
}

bool cz_noise_respond_begin(cz_noise_handshake *hs, const uint8_t *prologue, size_t prologue_size, const uint8_t key[CZ_KEY_SIZE],
                            const uint8_t *message, size_t message_size, uint8_t *payload)
{
    if (message_size < CZ_HANDSHAKE_FIRST_SIZE) {
        return false;
    }
    begin(hs, prologue, prologue_size, key);
    memcpy(hs->remote_public, message, CZ_KEY_SIZE);
    mix_ephemeral(hs, hs->remote_public);
    /* e1: the initiator's ML-KEM key. Its tag is the first to show whether the key is the right one. */
    const uint8_t *encrypted_kem = message + CZ_KEY_SIZE;
    if (!decrypt_and_hash(hs, encrypted_kem, CZ_KEM_PUBLIC_SIZE + CZ_TAG_SIZE, hs->kem.remote_public)) {
        return false;
    }
    const uint8_t *rest = encrypted_kem + CZ_KEM_PUBLIC_SIZE + CZ_TAG_SIZE;
    return decrypt_and_hash(hs, rest, message_size - (size_t)(rest - message), payload);
}

bool cz_noise_respond_finish(cz_noise_handshake *hs, const uint8_t ephemeral_private[CZ_KEY_SIZE], const uint8_t kem_random[CZ_KEM_RANDOM_SIZE],
                             const uint8_t *payload, size_t payload_size, uint8_t *message, cz_noise_transport *transport)
{
    uint8_t shared[32];
    bool ok = false;
    crypto_x25519_public_key(message, ephemeral_private);
    mix_ephemeral(hs, message);
    if (agree(ephemeral_private, hs->remote_public, shared)) {
        mix_key(hs, shared, 32);
        /*
         * ekem1: encapsulate to the initiator's ML-KEM key; the ciphertext is written where it is
         * sent and encrypted there. Fails on a key that does not pass the input check of FIPS 203
         * (section 7.2), and when the heap cannot lend the temporaries.
         */
        uint8_t *ciphertext = message + CZ_KEY_SIZE;
        if (cz_mlkem768_enc_derand(ciphertext, shared, hs->kem.remote_public, kem_random) == 0) {
            encrypt_and_hash(hs, ciphertext, CZ_KEM_CIPHERTEXT_SIZE, ciphertext);
            mix_key(hs, shared, 32);
            encrypt_and_hash(hs, payload, payload_size, ciphertext + CZ_KEM_CIPHERTEXT_SIZE + CZ_TAG_SIZE);

            /* The first key protects what the initiator sends, the second what the responder sends. */
            split(hs, transport->receive_key, transport->send_key);
            transport->send_counter = 0;
            transport->receive_counter = 0;
            ok = true;
        }
    }
    crypto_wipe(shared, sizeof shared);
    crypto_wipe(hs, sizeof *hs);
    return ok;
}

bool cz_noise_initiate(cz_noise_handshake *hs, const uint8_t *prologue, size_t prologue_size, const uint8_t key[CZ_KEY_SIZE],
                       const uint8_t ephemeral_private[CZ_KEY_SIZE], const uint8_t kem_seed[CZ_KEM_SEED_SIZE], const uint8_t *payload,
                       size_t payload_size, uint8_t *message)
{
    begin(hs, prologue, prologue_size, key);
    memcpy(hs->ephemeral, ephemeral_private, CZ_KEY_SIZE);
    crypto_x25519_public_key(message, ephemeral_private);
    mix_ephemeral(hs, message);
    /* e1: a fresh ML-KEM key pair; the public half is written where it is sent and encrypted there. */
    uint8_t *kem_public = message + CZ_KEY_SIZE;
    if (cz_mlkem768_keypair_derand(kem_public, hs->kem.secret, kem_seed) != 0) {
        crypto_wipe(hs, sizeof *hs);
        return false;
    }
    encrypt_and_hash(hs, kem_public, CZ_KEM_PUBLIC_SIZE, kem_public);
    encrypt_and_hash(hs, payload, payload_size, kem_public + CZ_KEM_PUBLIC_SIZE + CZ_TAG_SIZE);
    return true;
}

bool cz_noise_initiate_finish(cz_noise_handshake *hs, uint8_t *message, size_t message_size, uint8_t *payload, cz_noise_transport *transport)
{
    uint8_t shared[32];
    bool ok = false;
    if (message_size >= CZ_HANDSHAKE_SECOND_SIZE) {
        mix_ephemeral(hs, message);
        uint8_t *ciphertext = message + CZ_KEY_SIZE;
        uint8_t *rest = ciphertext + CZ_KEM_CIPHERTEXT_SIZE + CZ_TAG_SIZE;
        if (agree(hs->ephemeral, message, shared)) {
            mix_key(hs, shared, 32);
            /*
             * ekem1. Decapsulation does not fail on a forged ciphertext (implicit rejection): it
             * yields an unrelated secret, and the payload's tag below does not verify. It fails
             * only when the heap cannot lend the temporaries.
             */
            ok = decrypt_and_hash(hs, ciphertext, CZ_KEM_CIPHERTEXT_SIZE + CZ_TAG_SIZE, ciphertext)
                 && cz_mlkem768_dec(shared, ciphertext, hs->kem.secret) == 0;
            if (ok) {
                mix_key(hs, shared, 32);
                ok = decrypt_and_hash(hs, rest, message_size - (size_t)(rest - message), payload);
            }
            if (ok) {
                split(hs, transport->send_key, transport->receive_key);
                transport->send_counter = 0;
                transport->receive_counter = 0;
            }
        }
    }
    crypto_wipe(shared, sizeof shared);
    crypto_wipe(hs, sizeof *hs);
    return ok;
}

void cz_noise_encrypt(cz_noise_transport *transport, uint8_t *data, size_t size)
{
    aead_encrypt(transport->send_key, transport->send_counter++, NULL, 0, data, size);
}

bool cz_noise_decrypt(cz_noise_transport *transport, uint8_t *data, size_t size)
{
    if (size < CZ_TAG_SIZE) {
        return false;
    }
    return aead_decrypt(transport->receive_key, transport->receive_counter++, NULL, 0, data, size - CZ_TAG_SIZE, data + size - CZ_TAG_SIZE, data);
}
