// draft-irtf-cfrg-aegis-aead-15, Appendix A.2.2, vector 1.
#include <aegis.h>
#include <string.h>

int main(void) {
    const unsigned char key[16] = {0x10, 1}, nonce[16] = {0x10, 0, 2}, plain[16] = {0};
    const unsigned char expected[32] = {
        0xc1, 0xc0, 0xe5, 0x8b, 0xd9, 0x13, 0x00, 0x6f, 0xeb, 0xa0, 0x0f, 0x4b, 0x3c, 0xc3, 0x59, 0x4e,
        0xab, 0xe0, 0xec, 0xe8, 0x0c, 0x24, 0x86, 0x8a, 0x22, 0x6a, 0x35, 0xd1, 0x6b, 0xda, 0xe3, 0x7a
    };
    unsigned char sealed[32], recovered[16];
    if (aegis_init() != 0 ||
        aegis128l_encrypt_detached(sealed, sealed + 16, 16, plain, 16, NULL, 0, nonce, key) ||
        memcmp(sealed, expected, sizeof expected) ||
        aegis128l_decrypt_detached(recovered, sealed, 16, sealed + 16, 16, NULL, 0, nonce, key) ||
        memcmp(plain, recovered, sizeof plain)) return 1;
    sealed[31] ^= 1;
    return aegis128l_decrypt_detached(recovered, sealed, 16, sealed + 16, 16, NULL, 0, nonce, key) == 0;
}
