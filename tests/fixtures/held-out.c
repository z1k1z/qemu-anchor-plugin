/* Public hash APIs, independently labelled via their output on known data. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>
#include <md5.h>
#include <sha1.h>
#include <sha2.h>
#include <gnutls/crypto.h>

static unsigned char input[65536];

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    size_t n = strtoul(argv[2], NULL, 10);
    if (!n || n > sizeof(input)) return 3;
    for (size_t i = 0; i < n; i++) input[i] = (uint8_t)(29*i + 17);
    char hex[129];
    unsigned char digest[64];
#define CASE(name, libmd, gnutls, size) \
    if (!strcmp(argv[1], "md-" name)) { \
        if (!libmd(input, n, hex)) return 4; \
        puts(hex); return 0; \
    } \
    if (!strcmp(argv[1], "tls-" name)) { \
        if (gnutls_hash_fast(gnutls, input, n, digest)) return 5; \
        for (size_t j = 0; j < size; j++) printf("%02x", digest[j]); \
        putchar('\n'); return 0; \
    }
    CASE("md5", MD5Data, GNUTLS_DIG_MD5, 16)
    CASE("sha1", SHA1Data, GNUTLS_DIG_SHA1, 20)
    CASE("sha224", SHA224Data, GNUTLS_DIG_SHA224, 28)
    CASE("sha256", SHA256Data, GNUTLS_DIG_SHA256, 32)
    CASE("sha384", SHA384Data, GNUTLS_DIG_SHA384, 48)
    CASE("sha512", SHA512Data, GNUTLS_DIG_SHA512, 64)
    return 6;
}
