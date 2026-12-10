/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_ROOT_COMMAND_H
#define BLOCKPOST_ROOT_COMMAND_H

/* Вызываются после bp_stdio_prepare(). Обе возвращают 1 на успехе и 0 на отказе.
 * root-generate возвращает закрытый PKCS#8 только в pipe.
 * root-sign читает два кадра u16be(len) с PKCS#8 и BPI4, затем serial и notAfter
 * (каждый u64be), затем EOF. Выход — BPR1, BPB1 и отделённая подпись.
 * На успехе перед данными идут статус 0 и длина u16be. При отказе — статус 2. */
int bp_root_generate(void);
int bp_root_sign(void);

#endif
