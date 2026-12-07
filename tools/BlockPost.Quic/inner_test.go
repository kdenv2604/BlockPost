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
)

func TestInnerClientCertificate(t *testing.T) {
	now := time.Now()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
	connection := tls.ConnectionState{PeerCertificates: []*x509.Certificate{selfSigned}}
	client := innerClientTLSConfig(hostname)
	if err := client.VerifyConnection(connection); err != nil {
		t.Fatalf("действующий P-256 сертификат отклонён: %v", err)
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
	forged := *selfSigned
	forged.Signature = append([]byte(nil), forged.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	if err := client.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&forged}}); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принят сертификат с повреждённой подписью")
	}
	if err := validateInnerCertificateChain([][]byte{selfSigned.Raw}, now); err != nil {
		t.Fatalf("действующий сертификат отклонён на стороне сервера: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaLeaf := testInnerCertificate(t, leafTemplate, leafTemplate, rsaKey.Public(), rsaKey)
	if err := validateInnerCertificateChain([][]byte{rsaLeaf.Raw}, now); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("сервер принял листовой сертификат с ключом RSA")
	}
	if err := client.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{rsaLeaf}}); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("клиент принял листовой сертификат с ключом RSA")
	}
	if unavailable(errors.Join(errInvalidInnerCertificate, context.DeadlineExceeded)) {
		t.Fatal("отказ проверки ECDSA-сертификата разрешил переход на другой транспорт")
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
	rsaRoot := testInnerCertificate(t, rootTemplate, rootTemplate, rsaKey.Public(), rsaKey)
	ecdsaLeafFromRSA := testInnerCertificate(t, leafTemplate, rsaRoot, leafKey.Public(), rsaKey)
	rsaRoots := x509.NewCertPool()
	rsaRoots.AddCert(rsaRoot)
	if err := validateInnerCertificates([]*x509.Certificate{ecdsaLeafFromRSA, rsaRoot}, hostname, now, rsaRoots); !errors.Is(err, errInvalidInnerCertificate) {
		t.Fatal("принята цепочка ECDSA-листа, подписанного RSA")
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
}
