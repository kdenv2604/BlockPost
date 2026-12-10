/* SPDX-License-Identifier: MIT */
#if defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/resource.h>
#if defined(__linux__)
#include <sys/prctl.h>
#elif defined(__FreeBSD__)
#include <sys/procctl.h>
#include <unistd.h>
#endif
#endif

#include <openssl/crypto.h>
#include <openssl/ssl.h>

#if OPENSSL_VERSION_MAJOR != BP_OPENSSL_MAJOR || OPENSSL_VERSION_MINOR != BP_OPENSSL_MINOR || \
    OPENSSL_VERSION_PATCH != BP_OPENSSL_PATCH
#error "OpenSSL headers do not match the pinned source version."
#endif

static int restrict_process(void)
{
#if defined(_WIN32)
    SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX);
#else
    const struct rlimit disabled = {0, 0};
    if (setrlimit(RLIMIT_CORE, &disabled) != 0)
        return 0;
#if defined(__linux__)
    if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0)
        return 0;
#elif defined(__FreeBSD__)
    int trace = PROC_TRACE_CTL_DISABLE;
    if (procctl(P_PID, (id_t)getpid(), PROC_TRACE_CTL, &trace) != 0)
        return 0;
#endif
#endif
    return 1;
}

int main(int argc, char **argv)
{
    if (!restrict_process()) {
        fputs("BlockPost.Quic: process protection failed\n", stderr);
        return 1;
    }

    if (argc != 2 || strcmp(argv[1], "--version") != 0) {
        fputs("Usage: BlockPost.Quic --version\n", stderr);
        return 2;
    }

    /* Инициализируем библиотеку явно до любого другого вызова OpenSSL. */
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1 ||
        OPENSSL_version_major() != BP_OPENSSL_MAJOR ||
        OPENSSL_version_minor() != BP_OPENSSL_MINOR ||
        OPENSSL_version_patch() != BP_OPENSSL_PATCH) {
        fputs("BlockPost.Quic: pinned OpenSSL initialization failed\n", stderr);
        return 1;
    }

    printf("BlockPost.Quic %s\nsource=%s\n%s\nprofile=blockpost-pq-tls13-v4\nstage=M0\n",
           BP_RELEASE_VERSION, BP_REVISION, OpenSSL_version(OPENSSL_VERSION));
    return 0;
}
