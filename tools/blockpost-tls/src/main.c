/* SPDX-License-Identifier: MIT */
#if defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif

#include "dual-keys.h"
#include "inner-command.h"
#include "net-socket.h"
#include "root-command.h"
#include "stdio-bridge.h"
#include "transport-quic.h"
#include "transport-tcp.h"
#include "transport-wss.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <signal.h>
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
    if (setrlimit(RLIMIT_CORE, &disabled) != 0 || signal(SIGPIPE, SIG_IGN) == SIG_ERR)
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

static int run(int argc, char **argv)
{
    if (!restrict_process()) {
        fputs("BlockPost.Quic: process protection failed\n", stderr);
        return 1;
    }

    /* Инициализируем библиотеку явно до любого другого вызова OpenSSL. */
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1 ||
        OPENSSL_version_major() != BP_OPENSSL_MAJOR ||
        OPENSSL_version_minor() != BP_OPENSSL_MINOR ||
        OPENSSL_version_patch() != BP_OPENSSL_PATCH) {
        fputs("BlockPost.Quic: pinned OpenSSL initialization failed\n", stderr);
        return 1;
    }

    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("BlockPost.Quic %s\nsource=%s\n%s\nprofile=blockpost-pq-tls13-v4\nstage=M6-root-binding\n",
               BP_RELEASE_VERSION, BP_REVISION, OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }

    const int dial = argc > 1 && strcmp(argv[1], "dial-tcp") == 0;
    const int serve = argc > 1 && strcmp(argv[1], "serve-tcp") == 0;
    const int dial_wss = argc > 1 && strcmp(argv[1], "dial-wss") == 0;
    const int serve_wss = argc > 1 && strcmp(argv[1], "serve-wss") == 0;
    const int dial_quic = argc > 1 && strcmp(argv[1], "dial-inner") == 0;
    const int serve_quic = argc > 1 && strcmp(argv[1], "serve-inner") == 0;
    const int generate = argc > 1 && strcmp(argv[1], "identity-generate") == 0;
    const int public_identity = argc > 1 && strcmp(argv[1], "identity-public") == 0;
    const int root_generate = argc > 1 && strcmp(argv[1], "root-generate") == 0;
    const int root_sign = argc > 1 && strcmp(argv[1], "root-sign") == 0;
    const int auth = argc > 1 && strcmp(argv[1], "auth-inner") == 0;
    if (!dial && !serve && !dial_wss && !serve_wss && !dial_quic && !serve_quic
        && !generate && !public_identity && !root_generate && !root_sign && !auth) {
        fputs("BlockPost.Quic: unrecognized command\n", stderr);
        return 2;
    }
    if (!bp_stdio_prepare())
        return 1;
    if (((dial || dial_wss || dial_quic) && argc != 4 && argc != 5)
        || ((serve || serve_wss || serve_quic) && argc != 5)
        || ((generate || public_identity || root_generate || root_sign) && argc != 2)
        || (auth && (argc != 4
                     || (strcmp(argv[2], "client") != 0 && strcmp(argv[2], "server") != 0)))
        || bp_net_init(NULL) != BP_NET_OK) {
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
        return 1;
    }
    const char *client_certificate = argc == 5 ? argv[4] : NULL;
    const int ok = dial ? bp_dial_tcp(argv[2], argv[3], client_certificate)
        : serve ? bp_serve_tcp(argv[2], argv[3], argv[4])
        : dial_wss ? bp_dial_wss(argv[2], argv[3], client_certificate)
        : serve_wss ? bp_serve_wss(argv[2], argv[3], argv[4])
        : dial_quic ? bp_dial_quic(argv[2], argv[3], client_certificate)
        : serve_quic ? bp_serve_quic(argv[2], argv[3], argv[4])
        : generate ? bp_identity_generate()
        : public_identity ? bp_identity_public()
        : root_generate ? bp_root_generate()
        : root_sign ? bp_root_sign()
        : bp_auth_inner(strcmp(argv[2], "server") == 0 ? BP_TLS_SERVER : BP_TLS_CLIENT, argv[3]);
    bp_net_cleanup();
    return ok ? 0 : 1;
}

#ifdef _WIN32
int wmain(int argc, wchar_t **wide_argv)
{
    char *argv[5] = {0};
    int status = 2;

    if (argc < 1 || argc > (int)(sizeof(argv) / sizeof(argv[0])))
        return status;
    /* OpenSSL открывает пути UTF-8. Системная кодовая страница здесь
     * потеряла бы часть имён файлов до проверки сертификата. */
    for (int i = 1; i < argc; ++i) {
        const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide_argv[i],
                                               -1, NULL, 0, NULL, NULL);
        if (length <= 0)
            goto finished;
        argv[i] = malloc((size_t)length);
        if (argv[i] == NULL
            || WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide_argv[i],
                                   -1, argv[i], length, NULL, NULL) != length)
            goto finished;
    }
    status = run(argc, argv);

finished:
    for (int i = 1; i < argc; ++i)
        free(argv[i]);
    return status;
}
#else
int main(int argc, char **argv)
{
    return run(argc, argv);
}
#endif
