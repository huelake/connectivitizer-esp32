/*
 * The configuration of mlkem-native (mlkem_native.c) for this library, in place of the upstream
 * mlkem/mlkem_native_config.h, which documents every option. Ours: ML-KEM-768 only, the portable
 * C code (no native backends), no random number generator of its own (the library passes the
 * randomness in from cz_random, and the test vectors pass fixed values), and the large
 * temporaries on the heap rather than on the stack of the task that runs the agent.
 */
#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX cz_mlkem768

/* Only keypair_derand, enc_derand and dec: the randomness comes from the caller. */
#define MLK_CONFIG_NO_RANDOMIZED_API

/* One compilation unit: everything but the API is static. */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

/* One Keccak state at a time instead of four side by side: less RAM, and without SIMD the four-way
   version gains nothing on these chips. */
#define MLK_CONFIG_SERIAL_FIPS202_ONLY

/*
 * Key generation, encapsulation and decapsulation need 10 to 14 KB of temporaries. On the stack
 * that would come on top of everything else on the agent's task; on the heap it is borrowed for a
 * few milliseconds. cz_pq_alloc (cz_util.c) returns memory aligned as the library's types require.
 */
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#if !defined(__ASSEMBLER__)
#include <stddef.h>
void *cz_pq_alloc(size_t size);
void cz_pq_free(void *pointer);
#define MLK_CUSTOM_ALLOC(v, T, N) T *v = (T *)cz_pq_alloc(sizeof(T) * (N))
#define MLK_CUSTOM_FREE(v, T, N) cz_pq_free(v)
#endif

#endif
