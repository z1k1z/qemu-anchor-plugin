/* Each invocation calls just one public library operation on test data.
 * Build with tests/crypto_bench.py, not as part of the plugin. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <sodium.h>
#include <nettle/nettle-meta.h>
#include <nettle/version.h>
#include <nettle/chacha.h>
#include <nettle/salsa20.h>
#include <nettle/aes.h>
#include <gcrypt.h>
#include <blake2.h>
#include <blake3.h>
#include <xxhash.h>
#include <zlib.h>
#include <zstd.h>

static unsigned char input[65536], output[131072], nonce[16], test_key[32];

static int nettle_digest(const struct nettle_hash *hash, size_t size)
{
    void *state = malloc(hash->context_size);
    if (!state) return 1;
    hash->init(state);
    hash->update(state, size, input);
#if NETTLE_VERSION_MAJOR >= 4
    hash->digest(state, output);
#else
    hash->digest(state, hash->digest_size, output);
#endif
    free(state);
    return 0;
}

static int library_call(const char *test, size_t size)
{
    if (!strcmp(test, "sodium-poly1305"))
        return crypto_onetimeauth_poly1305(output, input, size, test_key);
    if (!strcmp(test, "gcrypt-poly1305")) {
        gcry_mac_hd_t h;
        size_t len = 16;
        if (gcry_mac_open(&h, GCRY_MAC_POLY1305, 0, NULL) || gcry_mac_setkey(h, test_key, 32) ||
            gcry_mac_write(h, input, size) || gcry_mac_read(h, output, &len)) return 4;
        gcry_mac_close(h);
        return 0;
    }
    if (!strcmp(test, "openssl-poly1305")) {
        return !EVP_Q_mac(NULL, "POLY1305", NULL, NULL, NULL, test_key, 32, input, size,
                          output, sizeof(output), NULL);
    }
    if (!strcmp(test, "sodium-chacha20"))
        return crypto_stream_chacha20_xor(output, input, size, nonce, test_key);
    if (!strcmp(test, "sodium-salsa20"))
        return crypto_stream_salsa20_xor(output, input, size, nonce, test_key);
    if (!strcmp(test, "sodium-blake2b"))
        return crypto_generichash_blake2b(output, 32, input, size, NULL, 0);
    if (!strcmp(test, "sodium-sha256")) return crypto_hash_sha256(output, input, size);
    if (!strcmp(test, "sodium-sha512")) return crypto_hash_sha512(output, input, size);
    if (!strcmp(test, "nettle-chacha20")) {
        struct chacha_ctx c;
        chacha_set_key(&c, test_key);
        chacha_set_nonce(&c, nonce);
        chacha_crypt(&c, size, output, input);
    } else if (!strcmp(test, "nettle-salsa20")) {
        struct salsa20_ctx c;
        salsa20_256_set_key(&c, test_key);
        salsa20_set_nonce(&c, nonce);
        salsa20_crypt(&c, size, output, input);
    } else if (!strcmp(test, "nettle-aes")) {
        struct aes128_ctx c;
        aes128_set_encrypt_key(&c, test_key);
        aes128_encrypt(&c, size, output, input);
    } else if (!strcmp(test, "nettle-md5")) return nettle_digest(&nettle_md5, size);
    else if (!strcmp(test, "nettle-sha1")) return nettle_digest(&nettle_sha1, size);
    else if (!strcmp(test, "nettle-sha256")) return nettle_digest(&nettle_sha256, size);
    else if (!strcmp(test, "nettle-sha512")) return nettle_digest(&nettle_sha512, size);
    else if (!strcmp(test, "nettle-sha3")) return nettle_digest(&nettle_sha3_256, size);
    else if (!strcmp(test, "openssl-chacha20") || !strcmp(test, "openssl-aes") ||
               !strcmp(test, "openssl-sm4")) {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        const EVP_CIPHER *type = !strcmp(test, "openssl-aes") ? EVP_aes_128_ctr() :
                                 !strcmp(test, "openssl-sm4") ? EVP_sm4_ctr() : EVP_chacha20();
        int n;
        if (!ctx || !EVP_EncryptInit_ex(ctx, type, NULL, test_key, nonce) ||
            !EVP_EncryptUpdate(ctx, output, &n, input, (int)size)) return 2;
        EVP_CIPHER_CTX_free(ctx);
    } else if (!strcmp(test, "openssl-aes-gcm") || !strcmp(test, "openssl-chacha-poly")) {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        const EVP_CIPHER *type = !strcmp(test, "openssl-aes-gcm") ?
                                 EVP_aes_128_gcm() : EVP_chacha20_poly1305();
        int n, tail;
        if (!ctx || !EVP_EncryptInit_ex(ctx, type, NULL, test_key, nonce) ||
            !EVP_EncryptUpdate(ctx, output, &n, input, (int)size) ||
            !EVP_EncryptFinal_ex(ctx, output+n, &tail) ||
            !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, output+n+tail)) return 2;
        EVP_CIPHER_CTX_free(ctx);
    } else if (!strcmp(test, "sodium-chacha-poly")) {
        return crypto_aead_chacha20poly1305_ietf_encrypt(output, NULL, input, size, NULL, 0,
                                                        NULL, nonce, test_key);
    } else if (!strcmp(test, "openssl-hmac-sha256") || !strcmp(test, "openssl-hmac-sha512")) {
        return !EVP_Q_mac(NULL, "HMAC", NULL, test+13, NULL, test_key, 32, input, size,
                          output, sizeof(output), NULL);
    } else if (!strcmp(test, "openssl-shake256")) {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (!ctx || !EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) ||
            !EVP_DigestUpdate(ctx, input, size) || !EVP_DigestFinalXOF(ctx, output, 64)) return 3;
        EVP_MD_CTX_free(ctx);
    } else if (!strncmp(test, "openssl-", 8)) {
        if (!EVP_Q_digest(NULL, test+8, NULL, input, size, output, NULL)) return 3;
    } else if (!strcmp(test, "gcrypt-chacha20") || !strcmp(test, "gcrypt-salsa20") ||
               !strcmp(test, "gcrypt-aes") || !strcmp(test, "gcrypt-sm4")) {
        gcry_cipher_hd_t h;
        int alg = !strcmp(test, "gcrypt-chacha20") ? GCRY_CIPHER_CHACHA20 :
                  !strcmp(test, "gcrypt-salsa20") ? GCRY_CIPHER_SALSA20 :
                  !strcmp(test, "gcrypt-sm4") ? GCRY_CIPHER_SM4 : GCRY_CIPHER_AES;
        int mode = (alg == GCRY_CIPHER_AES || alg == GCRY_CIPHER_SM4) ? GCRY_CIPHER_MODE_CTR : GCRY_CIPHER_MODE_STREAM;
        if (gcry_cipher_open(&h, alg, mode, 0) || gcry_cipher_setkey(h, test_key, mode == GCRY_CIPHER_MODE_CTR ? 16 : 32) ||
            gcry_cipher_setiv(h, nonce, mode == GCRY_CIPHER_MODE_CTR ? 16 : 8) ||
            gcry_cipher_encrypt(h, output, size, input, size)) return 4;
        gcry_cipher_close(h);
    } else if (!strncmp(test, "gcrypt-", 7)) {
        int alg = gcry_md_map_name(test+7);
        if (!alg) return 5;
        gcry_md_hash_buffer(alg, output, input, size);
    } else if (!strcmp(test, "libb2-blake2s")) return blake2s(output, input, NULL, 32, size, 0);
    else if (!strcmp(test, "libb2-blake2b")) return blake2b(output, input, NULL, 64, size, 0);
    else if (!strcmp(test, "libblake3")) {
        blake3_hasher state;
        blake3_hasher_init(&state);
        blake3_hasher_update(&state, input, size);
        blake3_hasher_finalize(&state, output, 32);
    } else if (!strcmp(test, "empty")) return 0;
    else if (!strcmp(test, "xxh64") || !strcmp(test, "xxh3")) {
        uint64_t value = !strcmp(test, "xxh64") ? XXH64(input, size, 0) : XXH3_64bits(input, size);
        memcpy(output, &value, sizeof(value));
    } else if (!strcmp(test, "crc32") || !strcmp(test, "adler32")) {
        uLong value = !strcmp(test, "crc32") ? crc32(0, input, size) : adler32(1, input, size);
        memcpy(output, &value, sizeof(value));
    } else if (!strcmp(test, "zlib")) {
        uLongf len = sizeof(output);
        return compress(output, &len, input, size) != Z_OK;
    } else if (!strcmp(test, "zstd")) {
        return ZSTD_isError(ZSTD_compress(output, sizeof(output), input, size, 5));
    } else if (!strcmp(test, "prng")) {
        uint32_t x = 1;
        for (size_t i = 0; i < size; i++) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            output[i] = (uint8_t)x;
        }
    } else return 6;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--openssl-version")) {
        puts(OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    if (argc != 4) return 1;
    size_t size = strtoul(argv[2], NULL, 10), repetitions = strtoul(argv[3], NULL, 10);
    if (!size || size > sizeof(input) || size % 16 || !repetitions) return 1;
    for (size_t i = 0; i < size; i++) input[i] = (uint8_t)(i * 13 + (i >> 7));
    if (!strncmp(argv[1], "sodium-", 7) && sodium_init() < 0) return 1;
    if (!strncmp(argv[1], "gcrypt-", 7) && !gcry_check_version(NULL)) return 1;
    for (size_t i = 0; i < repetitions; i++) {
        int status = library_call(argv[1], size);
        if (status) return status;
    }
    /* Include every produced byte in the native/QEMU comparison, even
     * when the operation has variable output size. The tail starts zeroed. */
    return fwrite(output, 1, sizeof(output), stdout) != sizeof(output);
}
