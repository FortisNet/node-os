// SPDX-License-Identifier: GPL-2.0-only
/* Link the same one-shot AEGIS-128L code as the lab worker. Never use
 * Linux's "aegis128" transform: it implements a different algorithm. */
#include <linux/build_bug.h>
#include <linux/string.h>
#include <crypto/utils.h>
#include "crypto.h"

typedef long long aes_block_t __attribute__((vector_size(16)));
static inline aes_block_t load_block(const void *ptr)
{
	aes_block_t value;
	memcpy(&value, ptr, 16);
	return value;
}
#define AES_BLOCK_LENGTH 16
#define AES_BLOCK_XOR(a,b) ((a) ^ (b))
#define AES_BLOCK_AND(a,b) ((a) & (b))
#define AES_BLOCK_LOAD(a) load_block(a)
#define AES_BLOCK_LOAD_64x2(a,b) ((aes_block_t){(b),(a)})
#define AES_BLOCK_STORE(dst,x) do { aes_block_t value = (x); memcpy(dst, &value, 16); } while (0)
#ifdef CONFIG_ARM64
// ARM AESE adds the key first. AESENC adds it after MixColumns.
static inline aes_block_t aes_round(aes_block_t x, aes_block_t key)
{
	aes_block_t zero = {};
	asm("aese %0.16b, %1.16b\n\taesmc %0.16b, %0.16b" : "+w"(x) : "w"(zero));
	return x ^ key;
}
#define AES_ENC(a,b) aes_round((a),(b))
#else
#define AES_ENC(a,b) __builtin_ia32_aesenc128((a),(b))
#endif
#define CRYPTO_ALIGN(n) __aligned(n)
#define COMPILER_ASSERT(x) static_assert(x)
#define aegis_verify_16(a,b) crypto_memneq(a,b,16)
#define aegis_verify_32(a,b) crypto_memneq(a,b,32)
#include "upstream.h"

int fw_seal(u8 *out, const u8 *in, unsigned int len, const u8 *ad, unsigned int adlen,
	    const u8 *nonce, const u8 *key)
{
	return encrypt_detached(out, out + len, 16, in, len, ad, adlen, nonce, key);
}

int fw_open(u8 *out, const u8 *in, unsigned int len, const u8 *ad, unsigned int adlen,
	    const u8 *nonce, const u8 *key)
{
	return decrypt_detached(out, in, len, in + len, 16, ad, adlen, nonce, key);
}
