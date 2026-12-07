// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStreamCarrierHybridBoundary(t *testing.T) {
	for _, variant := range []struct {
		name, alpn string
		serve      func(context.Context, net.Listener, string, *tls.Config) error
	}{
		{"TCP", innerProtocol, serveTCPCarrier},
		{"WSS", websocketProtocol, serveWSSCarrier},
	} {
		t.Run(variant.name, func(t *testing.T) {
			// Относительный путь оставляет место в sockaddr_un даже в длинном checkout.
			dir, err := os.MkdirTemp(".", ".stream-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			bridgePath := filepath.Join(dir, "bridge")
			bridge, err := net.ListenUnix("unix", &net.UnixAddr{Name: bridgePath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = bridge.Close() })
			address, config := startTestStreamCarrier(t, bridgePath, variant.alpn, variant.serve)

			for _, group := range []tls.CurveID{tls.X25519, tls.SecP384r1MLKEM1024} {
				wrong := config.Clone()
				wrong.CurvePreferences = []tls.CurveID{group}
				conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, wrong)
				if err == nil {
					conn.Close()
					t.Fatalf("принята неподдерживаемая группа %v", group)
				}
			}
			if variant.alpn == innerProtocol {
				checkTCPBridge(t, address, config, bridge)
				return
			}
			checkWSSBridge(t, address, config, bridge)
		})
	}
}

func startTestStreamCarrier(t *testing.T, bridge, protocol string,
	serve func(context.Context, net.Listener, string, *tls.Config) error) (string, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	certificate := testInnerCertificate(t, template, template, key.Public(), key)
	security := tlsConfig()
	security.Certificates = []tls.Certificate{{Certificate: [][]byte{certificate.Raw}, PrivateKey: key}}
	security.NextProtos = []string{protocol}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracked := &carrierListener{Listener: listener, connections: make(map[*carrierConn]struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, tracked, bridge, security) }()
	t.Cleanup(func() {
		cancel()
		_ = tracked.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("тестовый слушатель не завершился")
		}
	})
	config := innerClientTLSConfig("127.0.0.1")
	config.ServerName = "127.0.0.1"
	config.NextProtos = []string{protocol}
	return listener.Addr().String(), config
}

func checkTCPBridge(t *testing.T, address string, config *tls.Config, bridge *net.UnixListener) {
	t.Helper()
	peer, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, config)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(4 * time.Second))
	if err := verifyHybridTLS(peer.ConnectionState()); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(peer, "запрос"); err != nil {
		t.Fatal(err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = bridge.SetDeadline(time.Now().Add(4 * time.Second))
	local, err := bridge.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	_ = local.SetDeadline(time.Now().Add(4 * time.Second))
	var header [innerSourceHeaderSize]byte
	if _, err := io.ReadFull(local, header[:]); err != nil {
		t.Fatal(err)
	}
	wantHeader, ok := innerSourceHeader(peer.LocalAddr())
	if !ok || header != wantHeader {
		t.Fatal("по сокету пришёл неверный адрес клиента")
	}
	if payload, err := io.ReadAll(local); err != nil || string(payload) != "запрос" {
		t.Fatalf("не получен запрос и EOF: %v", err)
	}
	if _, err := io.WriteString(local, "ответ после EOF"); err != nil {
		t.Fatal(err)
	}
	if err := local.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if payload, err := io.ReadAll(peer); err != nil || string(payload) != "ответ после EOF" {
		t.Fatalf("не получен ответ и EOF: %v", err)
	}
}

func checkWSSBridge(t *testing.T, address string, config *tls.Config, bridge *net.UnixListener) {
	t.Helper()
	type forwardedHeaders struct{ forwarded, address string }
	forwarded := make(chan forwardedHeaders, 1)
	backend := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		forwarded <- forwardedHeaders{request.Header.Get("Forwarded"), request.Header.Get("X-Forwarded-For")}
		conn, stream, err := http.NewResponseController(writer).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := fmt.Fprint(stream, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			return
		}
		if err := stream.Flush(); err != nil {
			return
		}
		if payload, err := io.ReadAll(stream); err == nil && string(payload) == "запрос" {
			_, _ = io.WriteString(conn, "ответ после EOF")
		}
	})}
	go func() { _ = backend.Serve(bridge) }()
	defer backend.Close()
	transport := &http.Transport{
		TLSClientConfig:       config,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	for _, path := range []string{"/", websocketPath} {
		response, err := client.Get("https://" + address + path)
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != http.StatusForbidden || !strings.Contains(string(page), "<h1>BlockPost</h1>") {
			t.Fatalf("ожидалась фирменная 403 для %s: %v", path, err)
		}
		if err := verifyHybridTLS(*response.TLS); err != nil {
			t.Fatal(err)
		}
	}
	request, err := http.NewRequest(http.MethodGet, "https://"+address+websocketPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	request.Header.Set("X-Forwarded-For", "192.0.2.1")
	request.Header.Set("Forwarded", "for=192.0.2.1")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("запрос Upgrade не дошёл до тестового бэкенда: %d", response.StatusCode)
	}
	wire, ok := response.Body.(interface {
		io.ReadWriteCloser
		CloseWrite() error
	})
	if !ok {
		t.Fatal("Upgrade не вернул двусторонний поток")
	}
	if _, err := io.WriteString(wire, "запрос"); err != nil {
		t.Fatal(err)
	}
	if err := wire.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if payload, err := io.ReadAll(wire); err != nil || string(payload) != "ответ после EOF" {
		t.Fatalf("WSS-прокси не передал ответ после EOF: %v", err)
	}
	select {
	case headers := <-forwarded:
		if headers != (forwardedHeaders{"", "127.0.0.1"}) {
			t.Fatal("до бэкенда дошёл подставной адрес")
		}
	default:
		t.Fatal("бэкенд не получил запрос")
	}
}
