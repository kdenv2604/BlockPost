// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	pqProcessHandshakeTimeout = 12 * time.Second
	pqCloseNotifyMarker       = "BLOCKPOST_TLS_CLOSE_NOTIFY\n"
)

var errPQTruncated = errors.New("BlockPost TLS transport ended without close_notify")

func runInnerProcess(ctx context.Context, args []string) (handled, ok bool) {
	if len(args) == 0 || (args[0] != "auth-inner" && args[0] != "identity-public") {
		return false, false
	}
	publicOnly := args[0] == "identity-public"
	if publicOnly && len(args) != 1 || !publicOnly &&
		(len(args) != 3 || (args[1] != "client" && args[1] != "server") || !filepath.IsAbs(args[2])) {
		_ = writeStatus(os.Stdout, statusRejected)
		return true, false
	}

	// Родитель передаёт секреты через stdin, а путь служебного сокета через argv.
	// При отмене закрываем вход и прерываем чтение, даже если получена только часть заголовка.
	stopRead := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer stopRead()
	identity, err := readPQIdentity(os.Stdin)
	if err != nil {
		_ = writeStatus(os.Stdout, statusRejected)
		fmt.Fprintln(os.Stderr, "BlockPost hybrid local identity rejected")
		return true, false
	}
	if publicOnly {
		return true, writePQProcessIdentity(os.Stdout, identity.publicBytes()) == nil
	}

	authenticated, err := authenticateInnerProcess(ctx, args[2], identity, args[1] == "server", os.Stdin, os.Stdout)
	if err != nil && !authenticated {
		_ = writeStatus(os.Stdout, statusRejected)
	}
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "BlockPost hybrid channel failed")
	}
	return true, err == nil
}

func authenticateInnerProcess(ctx context.Context, bridge string, identity *pqIdentity, server bool,
	input, output *os.File,
) (authenticated bool, err error) {
	config, err := identity.tlsConfig(server)
	if err != nil {
		return false, err
	}
	startup, cancel := context.WithTimeout(ctx, pqProcessHandshakeTimeout)
	defer cancel()
	var dialer net.Dialer
	raw, err := dialer.DialContext(startup, "unix", bridge)
	if err != nil {
		return false, err
	}
	defer raw.Close()
	strict := pqCiphertextConn{raw}
	var channel *tls.Conn
	if server {
		channel = tls.Server(strict, config)
	} else {
		channel = tls.Client(strict, config)
	}
	peer, err := pqAuthenticate(startup, channel, identity, server)
	if err != nil {
		return false, err
	}
	cancel()
	if err := writePQProcessIdentity(output, peer); err != nil {
		return true, err
	}
	return true, relayPQProcess(ctx, channel, input, output, os.Stderr)
}

func writePQProcessIdentity(output io.Writer, identity []byte) error {
	frame := make([]byte, 0, 3+len(identity))
	frame = append(frame, statusReady)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(identity)))
	frame = append(frame, identity...)
	return writePQFrame(output, frame)
}

type pqCiphertextConn struct{ net.Conn }

func (c pqCiphertextConn) Read(buffer []byte) (int, error) {
	read, err := c.Conn.Read(buffer)
	// crypto/tls может трактовать сырой EOF на границе записи как штатное
	// завершение. Здесь EOF должен быть следствием подлинного close_notify.
	if err == io.EOF {
		err = errPQTruncated
	}
	return read, err
}

func relayPQProcess(ctx context.Context, channel *tls.Conn, input, output *os.File, control io.Writer) error {
	defer input.Close()
	defer output.Close()
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(channel, input)
		if err == nil {
			// Закрываем запись TLS, сохраняя обратное направление для ответа.
			err = channel.CloseWrite()
		}
		done <- err
	}()
	go func() {
		_, err := io.Copy(output, channel)
		if err == nil {
			// stdout закрывается и при аварии. Родитель отличает подлинный
			// close_notify по сообщению отдельного управляющего канала.
			err = writePQFrame(control, []byte(pqCloseNotifyMarker))
			if err == nil {
				err = output.Close()
			}
		}
		done <- err
	}()
	for range 2 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			if err != nil {
				return err
			}
		}
	}
	return nil
}
