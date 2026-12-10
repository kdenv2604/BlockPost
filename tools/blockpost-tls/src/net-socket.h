/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_NET_SOCKET_H
#define BLOCKPOST_NET_SOCKET_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET bp_socket;
typedef int bp_socket_length;
#define BP_NET_INVALID_SOCKET INVALID_SOCKET
#else
#include <sys/socket.h>
typedef int bp_socket;
typedef socklen_t bp_socket_length;
#define BP_NET_INVALID_SOCKET (-1)
#endif

enum bp_net_result {
    BP_NET_OK = 0,
    BP_NET_UNAVAILABLE = 1,
    BP_NET_FAILED = 2,
    BP_NET_AGAIN,
    BP_NET_EOF
};

enum { BP_NET_READ = 1, BP_NET_WRITE = 2 };
#define BP_NET_WAIT_FOREVER UINT64_MAX

struct bp_net_watch {
    bp_socket socket;
    unsigned interests;
    unsigned ready;
};

/* native_error необязателен. Успешная операция сбрасывает его в 0. */
enum bp_net_result bp_net_init(int *native_error);
void bp_net_cleanup(void);
void bp_net_close(bp_socket socket);
enum bp_net_result bp_net_set_nonblocking(bp_socket socket, int *native_error);

uint64_t bp_net_now_ms(void);
uint64_t bp_net_deadline_after(uint32_t timeout_ms);

/* Все конечные дедлайны абсолютные и монотонные. UINT64_MAX означает ожидание без дедлайна.
 * Одно ожидание обслуживает до двух сокетов. При закрытии или ошибке вызывающий код
 * получает готовность и читает точный результат следующей операцией сокета. */
enum bp_net_result bp_net_wait(struct bp_net_watch *watches, size_t count,
                               uint64_t deadline_ms, int *native_error);

/* На успехе возвращают неблокирующий сокет. Accept сохраняет sockaddr ядра. */
enum bp_net_result bp_net_dial_tcp(const char *endpoint, uint64_t deadline_ms,
                                   bp_socket *socket, int *native_error);
enum bp_net_result bp_net_listen_tcp(const char *endpoint, int backlog,
                                     bp_socket *socket, int *native_error);
/* UDP dial подключён к peer. UDP listen принимает только числовой адрес привязки. */
enum bp_net_result bp_net_dial_udp(const char *endpoint, uint64_t deadline_ms,
                                   bp_socket *socket, int *native_error);
enum bp_net_result bp_net_listen_udp(const char *endpoint,
                                     bp_socket *socket, int *native_error);
enum bp_net_result bp_net_accept(bp_socket listener, struct sockaddr_storage *peer,
                                 bp_socket_length *peer_length, bp_socket *socket,
                                 int *native_error);
int bp_net_valid_unix_path(const char *absolute_path);
enum bp_net_result bp_net_connect_unix(const char *absolute_path, uint64_t deadline_ms,
                                       bp_socket *socket, int *native_error);

enum bp_net_result bp_net_recv(bp_socket socket, void *buffer, size_t capacity,
                               size_t *received, int *native_error);
enum bp_net_result bp_net_send(bp_socket socket, const void *buffer, size_t length,
                               size_t *sent, int *native_error);
enum bp_net_result bp_net_send_full(bp_socket socket, const void *buffer, size_t length,
                                    uint64_t deadline_ms, int *native_error);
enum bp_net_result bp_net_shutdown_write(bp_socket socket, int *native_error);

#endif
