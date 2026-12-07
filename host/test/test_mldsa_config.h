/*
 * mldsa-native configured for the tests, which sign grants as the control plane does: ML-DSA-44 with
 * key generation and signing, under its own prefix, next to the library's verify-only build
 * (src/vendor/mldsa_native_config.h). Randomness from cz_random; temporaries on the stack.
 */
#ifndef MLD_CONFIG_H
#define MLD_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX test_mldsa44
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
void cz_random(uint8_t *out, size_t size);
static inline int mld_randombytes(uint8_t *out, size_t size)
{
    cz_random(out, size);
    return 0;
}
#endif

#endif
