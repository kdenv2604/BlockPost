// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"time"
)

const (
	innerProtocol         = "blockpost-inner-stream/1"
	innerSourceMagic      = "BPI1"
	innerSourceHeaderSize = len(innerSourceMagic) + 1 + net.IPv6len
)

var errInvalidInnerCertificate = errors.New("QUIC inner transport requires a valid ECDSA P-256 certificate")

func innerClientTLSConfig(name string) *tls.Config {
	security := tlsConfig()
	// Этот режим явно проверяет SAN и подпись самоподписанного сертификата или цепочку доверия.
	// Идентификацию шлюза выполняет отдельное взаимное TLS-рукопожатие внутри потока.
	security.InsecureSkipVerify = true
	security.VerifyConnection = func(state tls.ConnectionState) error {
		return validateInnerCertificates(state.PeerCertificates, name, time.Now(), nil)
	}
	return security
}

func validateInnerCertificateChain(chain [][]byte, now time.Time) error {
	certificates := make([]*x509.Certificate, 0, len(chain))
	for _, der := range chain {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return errInvalidInnerCertificate
		}
		certificates = append(certificates, certificate)
	}
	return validateInnerCertificates(certificates, "", now, nil)
}

func validateInnerCertificates(certificates []*x509.Certificate, name string, now time.Time, roots *x509.CertPool) error {
	if len(certificates) == 0 {
		return errInvalidInnerCertificate
	}
	leaf := certificates[0]
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 ||
		leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.UnhandledCriticalExtensions) != 0 ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || (name != "" && leaf.VerifyHostname(name) != nil) {
		return errInvalidInnerCertificate
	}
	if len(certificates) == 1 && bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		if leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
			leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
			return errInvalidInnerCertificate
		}
		// Годность листа для TLS-сервера проверяем так же, как в обычной цепочке.
		roots = x509.NewCertPool()
		roots.AddCert(leaf)
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range certificates[1:] {
		intermediates.AddCert(certificate)
	}
	verified, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       name,
		CurrentTime:   now,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return errInvalidInnerCertificate
	}
	for _, path := range verified {
		valid := true
		for _, certificate := range path {
			_, ecdsaKey := certificate.PublicKey.(*ecdsa.PublicKey)
			signature := certificate.SignatureAlgorithm
			valid = valid && ecdsaKey && (signature == x509.ECDSAWithSHA256 ||
				signature == x509.ECDSAWithSHA384 || signature == x509.ECDSAWithSHA512)
		}
		if valid {
			return nil
		}
	}
	return errInvalidInnerCertificate
}

func innerSourceHeader(address net.Addr) ([innerSourceHeaderSize]byte, bool) {
	var header [innerSourceHeaderSize]byte
	peer, ok := address.(*net.UDPAddr)
	if !ok || peer == nil || peer.IP.IsUnspecified() || peer.IP.IsMulticast() {
		return header, false
	}
	copy(header[:], innerSourceMagic)
	if v4 := peer.IP.To4(); v4 != nil {
		header[len(innerSourceMagic)] = 4
		copy(header[len(innerSourceMagic)+1:], v4)
		return header, true
	}
	if v6 := peer.IP.To16(); v6 != nil {
		header[len(innerSourceMagic)] = 6
		copy(header[len(innerSourceMagic)+1:], v6)
		return header, true
	}
	return header, false
}

func writeInnerSourceHeader(socket *net.UnixConn, header []byte) error {
	if err := socket.SetWriteDeadline(time.Now().Add(bridgeConnectTimeout)); err != nil {
		return err
	}
	n, err := socket.Write(header)
	if err != nil {
		return err
	}
	if n != len(header) {
		return io.ErrShortWrite
	}
	return socket.SetWriteDeadline(time.Time{})
}
