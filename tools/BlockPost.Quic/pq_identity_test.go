// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"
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
		pair, err := pqAuthenticate(ctx, server, true)
		serverResult <- result{pair, err}
	}()
	pair, err := pqAuthenticate(ctx, client, false)
	if err != nil || !bytes.Equal(pair, testPQPublic(t, serverIdentity)) {
		t.Fatalf("клиент не подтвердил подпись шлюза ML-DSA-87: %v", err)
	}
	accepted := <-serverResult
	if accepted.err != nil || !bytes.Equal(accepted.pair, testPQPublic(t, clientIdentity)) {
		t.Fatalf("сервер не подтвердил подпись шлюза ML-DSA-87: %v", accepted.err)
	}
	state := client.ConnectionState()
	if state.CurveID != tls.MLKEM1024 || state.Version != tls.VersionTLS13 || state.DidResume {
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

func TestPQRequiresMLDSA87AndMLKEM1024(t *testing.T) {
	for _, name := range []string{"previous-classical", "previous-hybrid", "no-certificate", "wrong-parameters", "wrong-role", "wrong-alpn"} {
		t.Run(name, func(t *testing.T) {
			clientIdentity, serverIdentity := testPQIdentity(t), testPQIdentity(t)
			clientConfig, serverConfig := testPQConfig(t, clientIdentity, false), testPQConfig(t, serverIdentity, true)
			switch name {
			case "previous-classical":
				clientConfig.CurvePreferences = []tls.CurveID{previousClassicalGroup}
			case "previous-hybrid":
				clientConfig.CurvePreferences = []tls.CurveID{previousHybridGroup}
			case "no-certificate":
				clientConfig.Certificates = nil
			case "wrong-parameters":
				key := testMLDSAKey(t, mldsa.MLDSA65())
				template := &x509.Certificate{
					SerialNumber: big.NewInt(1),
					NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
					DNSNames: []string{pqCertificateDNS}, BasicConstraintsValid: true,
					KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				}
				leaf := testInnerCertificate(t, template, template, key, key)
				clientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}
			case "wrong-role":
				cert, err := selfSignedPQCertificate(pqCertificateDNS, clientIdentity, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
				if err != nil {
					t.Fatal(err)
				}
				clientConfig.Certificates = []tls.Certificate{cert}
			case "wrong-alpn":
				clientConfig.NextProtos = []string{"blockpost-test/wrong"}
			}
			client, server := testPQConnection(t, clientConfig, serverConfig)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverResult := make(chan error, 1)
			go func() {
				_, err := pqAuthenticate(ctx, server, true)
				serverResult <- err
			}()
			_ = client.HandshakeContext(ctx)
			if err := <-serverResult; err == nil {
				t.Fatal("сервер принял соединение без обязательной криптографии и протокола")
			}
		})
	}
}

func TestPQPrivateFrameAndRawTransportEOF(t *testing.T) {
	key := testPQIdentity(t)
	makeFrame := func(key *mldsa.PrivateKey) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(der))), der...)
	}
	frame := makeFrame(key)
	identity, err := readPQIdentity(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	public := testPQPublic(t, identity)
	if string(public[:4]) != "BPI3" || !bytes.Equal(public, testPQPublic(t, key)) {
		t.Fatal("неверный маркер или неверный ключ")
	}
	parsed, err := x509.ParsePKIXPublicKey(public[4:])
	if err != nil || !isPQPublicKey(parsed) {
		t.Fatalf("неверное кодирование ML-DSA-87 SPKI: %v", err)
	}
	trailing := append(bytes.Clone(frame), 0)
	binary.BigEndian.PutUint16(trailing[:2], uint16(len(trailing)-2))
	for _, malformed := range [][]byte{frame[:len(frame)-1], trailing, makeFrame(testMLDSAKey(t, mldsa.MLDSA65()))} {
		if _, err := readPQIdentity(bytes.NewReader(malformed)); err == nil {
			t.Fatal("недопустимый закрытый ключ принят")
		}
	}
	local, peer := net.Pipe()
	defer local.Close()
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = (pqCiphertextConn{local}).Read(make([]byte, 1))
	if !errors.Is(err, errPQTruncated) {
		t.Fatalf("сырое закрытие ошибочно принято за close_notify: %v", err)
	}
}

func testPQIdentity(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	return testMLDSAKey(t, mldsa.MLDSA87())
}

func testMLDSAKey(t *testing.T, parameters mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testPQPublic(t *testing.T, identity *mldsa.PrivateKey) []byte {
	t.Helper()
	public, err := encodePQIdentity(identity.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func testPQConfig(t *testing.T, identity *mldsa.PrivateKey, server bool) *tls.Config {
	t.Helper()
	config, err := pqIdentityTLSConfig(identity, server)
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
