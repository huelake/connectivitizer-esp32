/*
 * The configuration of mldsa-native (mldsa_native.c) for this library, in place of the upstream
 * mldsa/mldsa_native_config.h, which documents every option. Ours: ML-DSA-44 only, verification
 * only (a device checks the control plane's signatures and makes none), the portable C code, the
 * variant that needs less RAM, and its temporaries on the heap rather than on the stack of the
 * task that runs the agent.
 *
 * A build can name another configuration with MLD_CONFIG_FILE: host/test does, to sign the grants
 * of its tests.
 */
#ifndef MLD_CONFIG_H
#define MLD_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX cz_mldsa44

#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API

/* One compilation unit: everything but the API is static. */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/* Slower, but a verification needs about 9 KB of temporaries instead of about 24 KB. */
#define MLD_CONFIG_REDUCE_RAM

/* One Keccak state at a time: without SIMD the four-way version gains nothing on these chips. */
#define MLD_CONFIG_SERIAL_FIPS202_ONLY

/* The temporaries are borrowed from the heap for the moment of a verification; see mlkem_native_config.h. */
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#if !defined(__ASSEMBLER__)
#include <stddef.h>
void *cz_pq_alloc(size_t size);
void cz_pq_free(void *pointer);
#define MLD_CUSTOM_ALLOC(v, T, N) T *v = (T *)cz_pq_alloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) cz_pq_free(v)
#endif

#endif
