// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	previousClassicalGroup tls.CurveID = 29
	previousHybridGroup    tls.CurveID = 4588
)

func TestCarrierCertificateTrust(t *testing.T) {
	t.Setenv("BLOCKPOST_PQ_CA_FILE", "")
	now := time.Now()
	const hostname = "gateway.example.test"
	const ipAddress = "2001:db8::1"
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname}, IPAddresses: []net.IP{net.ParseIP(ipAddress)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafKey := testPQIdentity(t)
	selfSigned := testInnerCertificate(t, leafTemplate, leafTemplate, leafKey, leafKey)
	connection := tls.ConnectionState{
		Version: tls.VersionTLS13, CurveID: tls.MLKEM1024, PeerCertificates: []*x509.Certificate{selfSigned},
	}
	if err := innerClientTLSConfig(ipAddress).VerifyConnection(connection); err != nil {
		t.Fatalf("сертификат с точным IPv6 SAN отклонён: %v", err)
	}
	if err := innerClientTLSConfig(hostname).VerifyConnection(connection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят недоверенный сертификат на DNS-имя")
	}
	if err := validateCarrierCertificates(connection.PeerCertificates, ipAddress, now.Add(2*time.Hour), nil, true); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят просроченный сертификат")
	}
	forged := *selfSigned
	forged.Signature = append([]byte(nil), forged.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	forgedConnection := connection
	forgedConnection.PeerCertificates = []*x509.Certificate{&forged}
	if err := innerClientTLSConfig(ipAddress).VerifyConnection(forgedConnection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят сертификат с повреждённой подписью")
	}
	if err := validateInnerCertificateChain([][]byte{selfSigned.Raw}, now); err != nil {
		t.Fatalf("действующий сертификат отклонён на стороне сервера: %v", err)
	}
	if unavailable(errors.Join(errInvalidInnerCertificate, context.DeadlineExceeded)) {
		t.Fatal("отказ проверки сертификата разрешил переход на другой транспорт")
	}

	rootKey := testPQIdentity(t)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test BlockPost CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: leafTemplate.NotBefore, NotAfter: leafTemplate.NotAfter,
	}
	root := testInnerCertificate(t, rootTemplate, rootTemplate, rootKey, rootKey)
	leafFromCA := testInnerCertificate(t, leafTemplate, root, leafKey, rootKey)
	chain := []*x509.Certificate{leafFromCA, root}
	if err := validateCarrierCertificates(chain, hostname, now, x509.NewCertPool(), false); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("цепочка принята без доверия к её УЦ")
	}
	rootPath := filepath.Join(t.TempDir(), "ml-dsa-roots.pem")
	if err := writeCarrierPEM(rootPath, 0600, &pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BLOCKPOST_PQ_CA_FILE", rootPath)
	if err := innerClientTLSConfig(ipAddress).VerifyConnection(connection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("недоверенный лист по IP проигнорировал настроенный УЦ")
	}
	connection.PeerCertificates = chain
	if err := innerClientTLSConfig(hostname).VerifyConnection(connection); err != nil {
		t.Fatalf("доверенная цепочка ML-DSA-87 отклонена: %v", err)
	}
	if err := innerClientTLSConfig("other.example.test").VerifyConnection(connection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят сертификат с чужим SAN")
	}
	wrongKey := testMLDSAKey(t, mldsa.MLDSA65())
	wrongRoot := testInnerCertificate(t, rootTemplate, rootTemplate, wrongKey, wrongKey)
	wrongLeaf := testInnerCertificate(t, leafTemplate, wrongRoot, leafKey, wrongKey)
	wrongRoots := x509.NewCertPool()
	wrongRoots.AddCert(wrongRoot)
	if err := validateCarrierCertificates([]*x509.Certificate{wrongLeaf}, hostname, now, wrongRoots, false); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят лист с подписью другого набора параметров")
	}
	connection.PeerCertificates = append(chain, wrongRoot)
	if err := innerClientTLSConfig(hostname).VerifyConnection(connection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят список сертификатов с посторонним набором параметров")
	}
	if err := os.WriteFile(rootPath, []byte("  \r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := configuredCarrierRoots(); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("пустой файл доверия принят")
	}
}

func TestQUICRequiresPurePQTLS(t *testing.T) {
	t.Setenv("BLOCKPOST_PQ_CA_FILE", "")
	const hostname = "127.0.0.1"
	certificate, err := selfSignedPQCertificate(hostname, testPQIdentity(t),
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err != nil {
		t.Fatal(err)
	}
	security := tlsConfig()
	security.Certificates = []tls.Certificate{certificate}
	listener, err := quic.ListenAddr("127.0.0.1:0", security, quicConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	for _, variant := range []struct {
		label string
		group tls.CurveID
	}{
		{"MLKEM1024", tls.MLKEM1024},
		{"предыдущая классическая группа", previousClassicalGroup},
		{"предыдущая гибридная группа", previousHybridGroup},
	} {
		t.Run(variant.label, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			client := innerClientTLSConfig(hostname)
			client.ServerName = hostname
			client.CurvePreferences = []tls.CurveID{variant.group}
			connection, err := quic.DialAddr(ctx, listener.Addr().String(), client, quicConfig(false))
			if variant.group == tls.MLKEM1024 {
				if err != nil {
					t.Fatalf("чистое постквантовое рукопожатие не прошло: %v", err)
				}
				defer connection.CloseWithError(0, "")
				if err := verifyPQTLS(connection.ConnectionState().TLS); err != nil {
					t.Fatal(err)
				}
				return
			}
			if connection != nil {
				connection.CloseWithError(0, "")
				t.Fatal("принято рукопожатие с другой группой")
			}
			var transport *quic.TransportError
			const handshakeFailureAlert = 0x100 + 40
			if !errors.As(err, &transport) || transport.ErrorCode != handshakeFailureAlert ||
				unavailable(errors.Join(err, context.DeadlineExceeded)) {
				t.Fatalf("ожидался жёсткий отказ TLS без перехода на резервный транспорт: %v", err)
			}
		})
	}
	if unavailable(errors.Join(errInvalidPQTLS, context.DeadlineExceeded)) {
		t.Fatal("недопустимый режим рукопожатия разрешил переход на другой транспорт")
	}
	resumed := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024, DidResume: true}
	if err := verifyPQTLS(resumed); !errors.Is(err, errInvalidPQTLS) {
		t.Fatal("возобновлённое соединение принято")
	}
}

func testInnerCertificate(t *testing.T, template, issuer *x509.Certificate, publicKey, signer *mldsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, publicKey.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestInnerSourceHeader(t *testing.T) {
	const prefix = "BPI1"
	v4, ok := innerSourceHeader(&net.UDPAddr{IP: net.ParseIP("192.0.2.9")})
	if !ok || string(v4[:5]) != prefix+"\x04" || string(v4[5:9]) != "\xc0\x00\x02\x09" ||
		string(v4[9:]) != string(make([]byte, 12)) {
		t.Fatal("неканонический заголовок IPv4 источника")
	}
	ip := net.ParseIP("2001:db8::3")
	v6, ok := innerSourceHeader(&net.UDPAddr{IP: ip})
	if !ok || string(v6[:5]) != prefix+"\x06" || string(v6[5:]) != string(ip) {
		t.Fatal("неканонический заголовок IPv6 источника")
	}
	if _, ok := innerSourceHeader(&net.UDPAddr{IP: net.IPv6zero}); ok {
		t.Fatal("неопределённый адрес принят как источник QUIC")
	}
	tcp, ok := innerSourceHeader(&net.TCPAddr{IP: net.ParseIP("192.0.2.9")})
	if !ok || tcp != v4 {
		t.Fatal("заголовок TCP не совпал с каноническим IPv4 источника")
	}
}
