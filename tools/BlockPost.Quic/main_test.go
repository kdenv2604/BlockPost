package main

import (
	"errors"
	"testing"

	"github.com/quic-go/quic-go"
)

func TestUnavailableOnQUICIdleTimeout(t *testing.T) {
	idle := &quic.IdleTimeoutError{}
	if !unavailable(idle) {
		t.Fatal("таймаут ожидания пакетов должен разрешать переход на резервный транспорт")
	}

	const unknownAuthorityAlert = 0x100 + 48
	rejection := &quic.TransportError{ErrorCode: unknownAuthorityAlert}
	if unavailable(errors.Join(rejection, idle)) {
		t.Fatal("отказ проверки УЦ должен блокировать переход даже вместе с таймаутом")
	}
}
