// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"time"
)

const (
	pqInnerALPN      = "blockpost-inner/3"
	pqCertificateDNS = "blockpost-gateway.invalid"
	pqIdentityMagic  = "BPI3"
	pqMaxPrivateDER  = 512
)

var errPQIdentity = errors.New("BlockPost ML-DSA-87 identity rejected")

func readPQIdentity(input io.Reader) (*mldsa.PrivateKey, error) {
	var header [2]byte
	if _, err := io.ReadFull(input, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size == 0 || size > pqMaxPrivateDER {
		return nil, errPQIdentity
	}
	der := make([]byte, size)
	defer clear(der)
	if _, err := io.ReadFull(input, der); err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errPQIdentity
	}
	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok || !isPQPublicKey(key.PublicKey()) {
		return nil, errPQIdentity
	}
	canonical, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errPQIdentity
	}
	defer clear(canonical)
	if !bytes.Equal(der, canonical) {
		return nil, errPQIdentity
	}
	return key, nil
}

func isPQPublicKey(public any) bool {
	key, ok := public.(*mldsa.PublicKey)
	return ok && key != nil && key.Parameters().PublicKeySize() == mldsa.MLDSA87PublicKeySize
}

func encodePQIdentity(public *mldsa.PublicKey) ([]byte, error) {
	if !isPQPublicKey(public) {
		return nil, errPQIdentity
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, err
	}
	return append([]byte(pqIdentityMagic), spki...), nil
}

func selfSignedPQCertificate(name string, key *mldsa.PrivateKey, roles []x509.ExtKeyUsage) (tls.Certificate, error) {
	var serial [16]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return tls.Certificate{}, err
	}
	serial[0] |= 1
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial[:]),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           roles,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	if ip := net.ParseIP(name); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der}, PrivateKey: key,
		SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.MLDSA87},
	}, nil
}

func pqIdentityTLSConfig(key *mldsa.PrivateKey, server bool) (*tls.Config, error) {
	cert, err := selfSignedPQCertificate(pqCertificateDNS, key,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth})
	if err != nil {
		return nil, err
	}
	config := tlsConfig()
	config.NextProtos = []string{pqInnerALPN}
	config.Certificates = []tls.Certificate{cert}
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if err := verifyPQTLS(state); err != nil {
			return err
		}
		_, err := verifyPQCertificate(state.PeerCertificates, server)
		return err
	}
	if server {
		// Внутренний сертификат самоподписанный. Проверку выполняет VerifyConnection,
		// а владение ключом обе стороны подтверждают подписью CertificateVerify.
		config.ClientAuth = tls.RequireAnyClientCert
	} else {
		config.ServerName = pqCertificateDNS
		config.InsecureSkipVerify = true // VerifyConnection проверяет сертификат, Gateway проверяет закреплённый ключ.
	}
	return config, nil
}

func verifyPQCertificate(chain []*x509.Certificate, server bool) (*mldsa.PublicKey, error) {
	if len(chain) != 1 || !isPQCertificate(chain[0]) {
		return nil, errPQIdentity
	}
	cert := chain[0]
	if cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage != x509.KeyUsageDigitalSignature ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, errPQIdentity
	}
	usage := x509.ExtKeyUsageServerAuth
	if server {
		usage = x509.ExtKeyUsageClientAuth
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: pqCertificateDNS, KeyUsages: []x509.ExtKeyUsage{usage},
	}); err != nil {
		return nil, errPQIdentity
	}
	return cert.PublicKey.(*mldsa.PublicKey), nil
}

func pqAuthenticate(ctx context.Context, conn *tls.Conn, server bool) ([]byte, error) {
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if err := verifyPQTLS(state); err != nil {
		return nil, err
	}
	if !state.HandshakeComplete || state.NegotiatedProtocol != pqInnerALPN {
		return nil, errPQIdentity
	}
	peer, err := verifyPQCertificate(state.PeerCertificates, server)
	if err != nil {
		return nil, err
	}
	return encodePQIdentity(peer)
}

func writePQFrame(output io.Writer, frame []byte) error {
	written, err := output.Write(frame)
	if err == nil && written != len(frame) {
		err = io.ErrShortWrite
	}
	return err
}
