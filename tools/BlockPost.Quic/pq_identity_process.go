// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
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
	if len(args) == 0 {
		return false, false
	}
	switch args[0] {
	case "identity-generate":
		if len(args) != 1 {
			_ = writeStatus(os.Stdout, statusRejected)
			return true, false
		}
		return true, generatePrivatePQIdentity(os.Stdout)
	case "identity-public":
		if len(args) == 1 {
			break
		}
		_ = writeStatus(os.Stdout, statusRejected)
		return true, false
	case "auth-inner":
		if len(args) == 3 && (args[1] == "client" || args[1] == "server") && filepath.IsAbs(args[2]) {
			break
		}
		_ = writeStatus(os.Stdout, statusRejected)
		return true, false
	default:
		return false, false
	}

	// Родитель передаёт секреты через stdin, а путь служебного сокета через argv.
	// При отмене закрываем вход и прерываем чтение, даже если получена только часть заголовка.
	stopRead := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer stopRead()
	key, err := readPQIdentity(os.Stdin)
	if err != nil {
		_ = writeStatus(os.Stdout, statusRejected)
		fmt.Fprintln(os.Stderr, "BlockPost local ML-DSA-87 identity rejected")
		return true, false
	}
	if args[0] == "identity-public" {
		public, err := encodePQIdentity(key.PublicKey())
		if err != nil {
			_ = writeStatus(os.Stdout, statusRejected)
			return true, false
		}
		return true, writePQProcessPayload(os.Stdout, public) == nil
	}

	authenticated, err := authenticateInnerProcess(ctx, args[2], key, args[1] == "server", os.Stdin, os.Stdout)
	if err != nil && !authenticated {
		_ = writeStatus(os.Stdout, statusRejected)
	}
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "BlockPost post-quantum channel failed")
	}
	return true, err == nil
}

func generatePrivatePQIdentity(output io.Writer) bool {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		_ = writeStatus(output, statusRejected)
		return false
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		_ = writeStatus(output, statusRejected)
		return false
	}
	defer clear(der)
	return writePQProcessPayload(output, der) == nil
}

func authenticateInnerProcess(ctx context.Context, bridge string, key *mldsa.PrivateKey, server bool,
	input, output *os.File,
) (authenticated bool, err error) {
	config, err := pqIdentityTLSConfig(key, server)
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
	peer, err := pqAuthenticate(startup, channel, server)
	if err != nil {
		return false, err
	}
	cancel()
	if err := writePQProcessPayload(output, peer); err != nil {
		return true, err
	}
	return true, relayPQProcess(ctx, channel, input, output, os.Stderr)
}

func writePQProcessPayload(output io.Writer, payload []byte) error {
	var header [3]byte
	header[0] = statusReady
	binary.BigEndian.PutUint16(header[1:], uint16(len(payload)))
	if err := writePQFrame(output, header[:]); err != nil {
		return err
	}
	return writePQFrame(output, payload)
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
