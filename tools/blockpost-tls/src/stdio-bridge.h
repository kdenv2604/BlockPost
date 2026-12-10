/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_STDIO_BRIDGE_H
#define BLOCKPOST_STDIO_BRIDGE_H

#include "net-socket.h"

struct bp_stdio_bridge;

/* Вызывать до первого чтения идентификатора или вывода кадра. */
int bp_stdio_prepare(void);

/* Сетевая подсистема должна быть инициализирована вызывающей командой.
   Мост владеет обоими сокетами. Relay использует возвращённый сокет
   неблокирующим образом и самостоятельно его не закрывает. */
int bp_stdio_bridge_start(struct bp_stdio_bridge **bridge, bp_socket *relay_socket,
                          int emit_close_notify);

/* Вызывается relay после подтверждённого TLS EOF и отправки всей очереди. */
int bp_stdio_bridge_close_authenticated_output(void *bridge);

/* Останавливает оба работника и освобождает сокеты. Возвращает 1 только
   после успешной передачи потока. Допускает NULL при откате инициализации. */
int bp_stdio_bridge_finish(struct bp_stdio_bridge *bridge, int relay_succeeded);

#endif
