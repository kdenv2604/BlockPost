/* SPDX-License-Identifier: MIT */

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define BP_TEST_TEMP_PATH_SIZE (MAX_PATH + 1)
#else
#define _POSIX_C_SOURCE 200809L
#include <unistd.h>
#define BP_TEST_TEMP_PATH_SIZE 64
#endif

#include "tls-cert-policy.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/pem.h>

struct bundle_case {
    const char *name;
    X509 *first;
    X509 *second;
    const char *suffix;
    size_t minimum_size;
    int accepts;
};

static FILE *open_temp_bundle(char *path)
{
#ifdef _WIN32
    FILE *stream = NULL;
    char directory[BP_TEST_TEMP_PATH_SIZE];
    DWORD length = GetTempPathA((DWORD)sizeof(directory), directory);

    if (length == 0U || length >= sizeof(directory) ||
        GetTempFileNameA(directory, "bpc", 0, path) == 0U)
        return NULL;
    if (fopen_s(&stream, path, "wb") != 0) {
        (void)DeleteFileA(path);
        return NULL;
    }
#else
    static const char name[] = "/tmp/blockpost-ca-XXXXXX";
    FILE *stream;
    int fd;

    memcpy(path, name, sizeof(name));
    fd = mkstemp(path);
    if (fd < 0)
        return NULL;
    stream = fdopen(fd, "wb");
    if (stream == NULL) {
        (void)close(fd);
        (void)unlink(path);
        return NULL;
    }
#endif
    return stream;
}

static bool write_bundle(FILE *stream, const struct bundle_case *test)
{
    unsigned char spaces[4096];
    long current_size;

    if ((test->first != NULL && PEM_write_X509(stream, test->first) != 1) ||
        (test->second != NULL && PEM_write_X509(stream, test->second) != 1) ||
        (test->suffix != NULL && fputs(test->suffix, stream) == EOF))
        return false;
    if (test->minimum_size == 0U)
        return true;
    current_size = ftell(stream);
    if (current_size < 0 || (size_t)current_size > test->minimum_size)
        return false;

    /* Whitespace keeps the PEM valid and isolates the file-size check. */
    memset(spaces, ' ', sizeof(spaces));
    for (size_t left = test->minimum_size - (size_t)current_size; left != 0U;) {
        size_t chunk = left > sizeof(spaces) ? sizeof(spaces) : left;
        if (fwrite(spaces, 1, chunk, stream) != chunk)
            return false;
        left -= chunk;
    }
    return true;
}

static bool run_bundle_case(SSL_CTX *context, const struct bundle_case *test)
{
    char path[BP_TEST_TEMP_PATH_SIZE];
    FILE *stream = open_temp_bundle(path);
    X509_STORE *old_store = SSL_CTX_get_cert_store(context);
    bool passed = false;

    if (stream != NULL) {
        bool written = write_bundle(stream, test);
        if (fclose(stream) != 0)
            written = false;
        if (written && old_store != NULL && X509_STORE_up_ref(old_store) == 1) {
            int loaded = bp_tls_cert_load_ca_file(context, path);
            X509_STORE *new_store = SSL_CTX_get_cert_store(context);
            passed = loaded == test->accepts &&
                     ((new_store != old_store) == (test->accepts != 0));
            X509_STORE_free(old_store);
        }
        if (remove(path) != 0)
            passed = false;
    }
    fprintf(passed ? stdout : stderr, "%s CA bundle: %s\n",
            passed ? "PASS" : "FAIL", test->name);
    return passed;
}

int bp_test_ca_bundles(X509 *pq_ca, X509 *classical_ca)
{
    const size_t bundle_limit = 256U * 1024U;
    const struct bundle_case cases[] = {
        {"ML-DSA-87 CA accepted", pq_ca, NULL, NULL, 0, 1},
        {"PEM at 256 KiB accepted", pq_ca, NULL, NULL, bundle_limit, 1},
        {"P-384 CA rejected", classical_ca, NULL, NULL, 0, 0},
        {"empty file rejected", NULL, NULL, NULL, 0, 0},
        {"mixed CA bundle rejected", pq_ca, classical_ca, NULL, 0, 0},
        {"PEM above 256 KiB rejected", pq_ca, NULL, NULL, bundle_limit + 1U, 0},
        {"trailing non-PEM data rejected", pq_ca, NULL, "not a certificate\n", 0, 0},
    };
    SSL_CTX *context = bp_tls_ctx_new(BP_TLS_CLIENT, BP_TLS_TCP, 0);
    int passed = 1;

    if (context == NULL || pq_ca == NULL || classical_ca == NULL) {
        SSL_CTX_free(context);
        fprintf(stderr, "FAIL CA bundle: could not initialize fixture\n");
        return 0;
    }
    for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        if (!run_bundle_case(context, &cases[index]))
            passed = 0;
    }
    SSL_CTX_free(context);
    return passed;
}
