// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestInnerClientCertificate(t *testing.T) {
	now := time.Now()
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const hostname = "gateway.example.test"
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hostname},
		DNSNames:     []string{hostname},
		IPAddresses:  []net.IP{net.ParseIP("2001:db8::1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	selfSigned := testInnerCertificate(t, leafTemplate, leafTemplate, leafKey.Public(), leafKey)
	connection := tls.ConnectionState{
		Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{selfSigned},
	}
	client := innerClientTLSConfig(hostname)
	if err := client.VerifyConnection(connection); err != nil {
		t.Fatalf("действующий P-384 сертификат отклонён: %v", err)
	}
	if err := innerClientTLSConfig("2001:db8::1").VerifyConnection(connection); err != nil {
		t.Fatalf("сертификат с точным IPv6 SAN отклонён: %v", err)
	}
	if err := innerClientTLSConfig("other.example.test").VerifyConnection(connection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят сертификат с чужим SAN")
	}
	if err := validateInnerCertificates(connection.PeerCertificates, hostname, now.Add(2*time.Hour), nil); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят просроченный сертификат")
	}
	if err := validateCarrierCertificates(connection.PeerCertificates, hostname, now, x509.NewCertPool(), false); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят недоверенный самоподписанный сертификат при выключенном исключении")
	}
	forged := *selfSigned
	forged.Signature = append([]byte(nil), forged.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	forgedConnection := connection
	forgedConnection.PeerCertificates = []*x509.Certificate{&forged}
	if err := client.VerifyConnection(forgedConnection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят сертификат с повреждённой подписью")
	}
	if err := validateInnerCertificateChain([][]byte{selfSigned.Raw}, now); err != nil {
		t.Fatalf("действующий сертификат отклонён на стороне сервера: %v", err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Leaf := testInnerCertificate(t, leafTemplate, leafTemplate, p256Key.Public(), p256Key)
	if err := validateInnerCertificateChain([][]byte{p256Leaf.Raw}, now); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят листовой сертификат с ключом P-256")
	}
	sha256Template := *leafTemplate
	sha256Template.SignatureAlgorithm = x509.ECDSAWithSHA256
	sha256Leaf := testInnerCertificate(t, &sha256Template, &sha256Template, leafKey.Public(), leafKey)
	if err := validateInnerCertificateChain([][]byte{sha256Leaf.Raw}, now); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят листовой сертификат P-384 с подписью SHA-256")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaLeaf := testInnerCertificate(t, leafTemplate, leafTemplate, rsaKey.Public(), rsaKey)
	if err := validateInnerCertificateChain([][]byte{rsaLeaf.Raw}, now); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("сервер принял листовой сертификат с ключом RSA")
	}
	rsaConnection := connection
	rsaConnection.PeerCertificates = []*x509.Certificate{rsaLeaf}
	if err := client.VerifyConnection(rsaConnection); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("клиент принял листовой сертификат с ключом RSA")
	}
	if unavailable(errors.Join(errInvalidInnerCertificate, context.DeadlineExceeded)) {
		t.Fatal("отказ проверки ECDSA-сертификата разрешил переход на другой транспорт")
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test BlockPost CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		NotBefore:             leafTemplate.NotBefore,
		NotAfter:              leafTemplate.NotAfter,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	root := testInnerCertificate(t, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	leafFromCA := testInnerCertificate(t, leafTemplate, root, leafKey.Public(), rootKey)
	chain := []*x509.Certificate{leafFromCA, root}
	if err := validateInnerCertificates(chain, hostname, now, x509.NewCertPool()); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("цепочка принята без доверия к её УЦ")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if err := validateInnerCertificates(chain, hostname, now, roots); err != nil {
		t.Fatalf("доверенная цепочка ECDSA отклонена: %v", err)
	}
	rootTemplateP256 := *rootTemplate
	rootTemplateP256.SignatureAlgorithm = x509.ECDSAWithSHA384
	p256Root := testInnerCertificate(t, &rootTemplateP256, &rootTemplateP256, p256Key.Public(), p256Key)
	leafTemplateP384 := *leafTemplate
	leafTemplateP384.SignatureAlgorithm = x509.ECDSAWithSHA384
	leafFromP256 := testInnerCertificate(t, &leafTemplateP384, p256Root, leafKey.Public(), p256Key)
	p256Roots := x509.NewCertPool()
	p256Roots.AddCert(p256Root)
	// Корень не обязательно присылает удалённая сторона. Проверяем и построенный путь доверия.
	if err := validateInnerCertificates([]*x509.Certificate{leafFromP256}, hostname, now, p256Roots); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принята цепочка P-384/SHA-384 с ключом P-256 в доверенном корне")
	}
	rsaRoot := testInnerCertificate(t, rootTemplate, rootTemplate, rsaKey.Public(), rsaKey)
	ecdsaLeafFromRSA := testInnerCertificate(t, leafTemplate, rsaRoot, leafKey.Public(), rsaKey)
	rsaRoots := x509.NewCertPool()
	rsaRoots.AddCert(rsaRoot)
	if err := validateInnerCertificates([]*x509.Certificate{ecdsaLeafFromRSA, rsaRoot}, hostname, now, rsaRoots); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принята цепочка ECDSA-листа, подписанного RSA")
	}
}

func TestQUICRequiresHybridTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	const hostname = "gateway.example.test"
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: hostname}, DNSNames: []string{hostname},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	certificate := testInnerCertificate(t, template, template, key.Public(), key)
	security := tlsConfig()
	security.Certificates = []tls.Certificate{{Certificate: [][]byte{certificate.Raw}, PrivateKey: key}}
	listener, err := quic.ListenAddr("127.0.0.1:0", security, quicConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	for _, variant := range []struct {
		label string
		group tls.CurveID
	}{
		{"обязательный гибридный обмен", tls.X25519MLKEM768},
		{"только X25519", tls.X25519},
		{"другой гибридный обмен", tls.SecP384r1MLKEM1024},
	} {
		t.Run(variant.label, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			client := innerClientTLSConfig(hostname)
			client.ServerName = hostname
			client.CurvePreferences = []tls.CurveID{variant.group}
			connection, err := quic.DialAddr(ctx, listener.Addr().String(), client, quicConfig(false))
			if variant.group == tls.X25519MLKEM768 {
				if err != nil {
					t.Fatalf("гибридное рукопожатие не прошло: %v", err)
				}
				defer connection.CloseWithError(0, "")
				if err := verifyHybridTLS(connection.ConnectionState().TLS); err != nil {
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
	if unavailable(errors.Join(errInvalidHybridTLS, context.DeadlineExceeded)) {
		t.Fatal("недопустимый режим рукопожатия разрешил переход на другой транспорт")
	}
	resumed := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, DidResume: true}
	if err := verifyHybridTLS(resumed); !errors.Is(err, errInvalidHybridTLS) {
		t.Fatal("возобновлённое соединение принято")
	}
}

func testInnerCertificate(t *testing.T, template, issuer *x509.Certificate, publicKey crypto.PublicKey,
	signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, publicKey, signer)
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
		t.Fatal("заголовок TCP не совпал с каноническим IPv4 источником")
	}
}
