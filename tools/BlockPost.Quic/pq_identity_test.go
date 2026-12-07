// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestPQMutualIdentityAndHalfClose(t *testing.T) {
	clientIdentity, serverIdentity := testPQIdentity(t), testPQIdentity(t)
	clientConfig, serverConfig := testPQConfig(t, clientIdentity, false), testPQConfig(t, serverIdentity, true)
	client, server := testPQConnection(t, clientConfig, serverConfig)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type result struct {
		pair []byte
		err  error
	}
	serverResult := make(chan result, 1)
	go func() {
		pair, err := pqAuthenticate(ctx, server, serverIdentity, true)
		serverResult <- result{pair, err}
	}()
	pair, err := pqAuthenticate(ctx, client, clientIdentity, false)
	if err != nil || !bytes.Equal(pair, serverIdentity.publicBytes()) {
		t.Fatalf("клиент не подтвердил обе подписи шлюза: %v", err)
	}
	accepted := <-serverResult
	if accepted.err != nil || !bytes.Equal(accepted.pair, clientIdentity.publicBytes()) {
		t.Fatalf("сервер не подтвердил обе подписи шлюза: %v", accepted.err)
	}
	state := client.ConnectionState()
	if state.CurveID != tls.X25519MLKEM768 || state.Version != tls.VersionTLS13 || state.DidResume {
		t.Fatal("использована неверная группа TLS или возобновление")
	}
	if err := server.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	input, toHelper := testPQPipe(t)
	fromHelper, output := testPQPipe(t)
	relayDone := make(chan error, 1)
	var control bytes.Buffer
	go func() { relayDone <- relayPQProcess(ctx, client, input, output, &control) }()
	if err := writePQFrame(toHelper, []byte("запрос")); err != nil {
		t.Fatal(err)
	}
	if err := toHelper.Close(); err != nil {
		t.Fatal(err)
	}
	request, err := io.ReadAll(server)
	if err != nil || string(request) != "запрос" {
		t.Fatalf("запрос или close_notify не дошёл: %v", err)
	}
	if err := writePQFrame(server, []byte("ответ после EOF")); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(fromHelper)
	if err != nil || string(response) != "ответ после EOF" {
		t.Fatalf("ответ после close_notify не дошёл: %v", err)
	}
	if err := <-relayDone; err != nil {
		t.Fatal(err)
	}
	if control.String() != pqCloseNotifyMarker {
		t.Fatal("родитель не получил метку проверенного close_notify")
	}
}

func TestPQRequiresBothSignaturesAndHybridGroup(t *testing.T) {
	for _, name := range []string{"classical-only", "other-hybrid", "tls-without-mldsa"} {
		t.Run(name, func(t *testing.T) {
			clientIdentity, serverIdentity := testPQIdentity(t), testPQIdentity(t)
			clientConfig, serverConfig := testPQConfig(t, clientIdentity, false), testPQConfig(t, serverIdentity, true)
			switch name {
			case "classical-only":
				clientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
			case "other-hybrid":
				clientConfig.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
			}
			client, server := testPQConnection(t, clientConfig, serverConfig)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverResult := make(chan error, 1)
			go func() {
				_, err := pqAuthenticate(ctx, server, serverIdentity, true)
				serverResult <- err
			}()
			handshake := client.HandshakeContext(ctx)
			if (name == "tls-without-mldsa") != (handshake == nil) {
				t.Fatalf("неожиданный результат рукопожатия TLS: %v", handshake)
			}
			_ = client.NetConn().Close()
			if err := <-serverResult; err == nil {
				t.Fatal("сервер принял соединение без согласованной гибридной группы и обеих подписей")
			}
		})
	}
}

func TestPQProofRejectsReplayAndSubstitution(t *testing.T) {
	client, server := testPQIdentity(t), testPQIdentity(t)
	binding := bytes.Repeat([]byte{1}, pqExporterSize)
	var signed bytes.Buffer
	if err := writePQProof(&signed, client, pqClientRole, binding, server.signingSPKI); err != nil {
		t.Fatal(err)
	}
	raw := signed.Bytes()
	public, err := readPQProof(bytes.NewReader(raw), pqClientRole, binding, client.signingSPKI, server.signingSPKI)
	if err != nil || !bytes.Equal(public, client.quantumPublic) {
		t.Fatalf("исходная подпись отклонена: %v", err)
	}

	for _, name := range []string{"new-session", "reflection", "receiver", "sender", "public-key", "signature", "missing"} {
		t.Run(name, func(t *testing.T) {
			frame := bytes.Clone(raw)
			exporter, from, to := binding, client.signingSPKI, server.signingSPKI
			role := pqClientRole
			switch name {
			case "new-session":
				exporter = bytes.Repeat([]byte{2}, pqExporterSize)
			case "reflection":
				role = pqServerRole
				frame[len(pqProofMagic)] = role
			case "receiver":
				to = client.signingSPKI
			case "sender":
				from = server.signingSPKI
			case "public-key":
				copy(frame[pqProofHeader:], server.quantumPublic)
			case "signature":
				frame[len(frame)-1] ^= 0x80
			case "missing":
				frame = frame[:pqProofHeader+mldsa65.PublicKeySize]
			}
			if _, err := readPQProof(bytes.NewReader(frame), role, exporter, from, to); err == nil {
				t.Fatal("изменённое доказательство принято")
			}
		})
	}
}

func TestPQPrivateFrameAndRawTransportEOF(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P384(), elliptic.P256()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(der)))
			frame = append(frame, der...)
			var seed [mldsa65.SeedSize]byte
			if _, err := rand.Read(seed[:]); err != nil {
				t.Fatal(err)
			}
			frame = append(frame, seed[:]...)
			identity, err := readPQIdentity(bytes.NewReader(frame))
			if curve != elliptic.P384() {
				if err == nil {
					t.Fatal("принят закрытый ключ P-256")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			pair := identity.publicBytes()
			if string(pair[:4]) != pqIdentityMagic ||
				int(binary.BigEndian.Uint16(pair[4:6])) != len(identity.signingSPKI) ||
				!bytes.Equal(pair[6:6+len(identity.signingSPKI)], identity.signingSPKI) ||
				!bytes.Equal(pair[6+len(identity.signingSPKI):], identity.quantumPublic) {
				t.Fatal("неверное кодирование двух открытых ключей")
			}
		})
	}
	local, peer := net.Pipe()
	defer local.Close()
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := (pqCiphertextConn{local}).Read(make([]byte, 1))
	if !errors.Is(err, errPQTruncated) {
		t.Fatalf("сырое закрытие ошибочно принято за close_notify: %v", err)
	}
}

func testPQIdentity(t *testing.T) *pqIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	identity, err := newPQIdentity(key, &seed)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func testPQConfig(t *testing.T, identity *pqIdentity, server bool) *tls.Config {
	t.Helper()
	config, err := identity.tlsConfig(server)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func testPQConnection(t *testing.T, clientConfig, serverConfig *tls.Config) (*tls.Conn, *tls.Conn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	rawClient, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawClient.Close() })
	if err := listener.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	rawServer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawServer.Close() })
	return tls.Client(pqCiphertextConn{rawClient}, clientConfig), tls.Server(pqCiphertextConn{rawServer}, serverConfig)
}

func testPQPipe(t *testing.T) (reader, writer *os.File) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	return reader, writer
}
