// SPDX-License-Identifier: GPL-2.0-only
/* The SIMD translation unit is only called between kernel_fpu_begin/end. */
int fw_seal(unsigned char *out, const unsigned char *in, unsigned int len,
            const unsigned char *ad, unsigned int adlen,
            const unsigned char *nonce, const unsigned char *key);
int fw_open(unsigned char *out, const unsigned char *in, unsigned int len,
            const unsigned char *ad, unsigned int adlen,
            const unsigned char *nonce, const unsigned char *key);
