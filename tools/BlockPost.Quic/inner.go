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

var errInvalidInnerCertificate = errors.New("BlockPost transport requires a valid ECDSA P-384 and SHA-384 certificate chain")
var errInvalidHybridTLS = errors.New("BlockPost transport requires a fresh TLS 1.3 connection using X25519MLKEM768")

func verifyHybridTLS(state tls.ConnectionState) error {
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.DidResume {
		return errInvalidHybridTLS
	}
	return nil
}

func innerClientTLSConfig(name string) *tls.Config {
	security := tlsConfig()
	// Этот режим явно проверяет SAN и подпись самоподписанного сертификата или цепочку доверия.
	// Идентификацию шлюза выполняет отдельное взаимное TLS-рукопожатие внутри потока.
	security.InsecureSkipVerify = true
	security.VerifyConnection = func(state tls.ConnectionState) error {
		if err := verifyHybridTLS(state); err != nil {
			return err
		}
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
	return validateCarrierCertificates(certificates, name, now, roots, true)
}

func validateCarrierCertificates(certificates []*x509.Certificate, name string, now time.Time, roots *x509.CertPool,
	allowUntrustedSelfSigned bool) error {
	if len(certificates) == 0 {
		return errInvalidInnerCertificate
	}
	for _, certificate := range certificates {
		if !isCarrierCertificate(certificate) {
			return errInvalidInnerCertificate
		}
	}
	leaf := certificates[0]
	if len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 ||
		leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.UnhandledCriticalExtensions) != 0 ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || (name != "" && leaf.VerifyHostname(name) != nil) {
		return errInvalidInnerCertificate
	}
	if allowUntrustedSelfSigned && len(certificates) == 1 && bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		if leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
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
			if !isCarrierCertificate(certificate) {
				valid = false
				break
			}
		}
		if valid {
			return nil
		}
	}
	return errInvalidInnerCertificate
}

func isCarrierCertificate(certificate *x509.Certificate) bool {
	if certificate == nil || certificate.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		return false
	}
	key, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	return ok && key.Curve == elliptic.P384()
}

func innerSourceHeader(address net.Addr) ([innerSourceHeaderSize]byte, bool) {
	var header [innerSourceHeaderSize]byte
	var ip net.IP
	switch peer := address.(type) {
	case *net.UDPAddr:
		if peer != nil {
			ip = peer.IP
		}
	case *net.TCPAddr:
		if peer != nil {
			ip = peer.IP
		}
	}
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return header, false
	}
	copy(header[:], innerSourceMagic)
	if v4 := ip.To4(); v4 != nil {
		header[len(innerSourceMagic)] = 4
		copy(header[len(innerSourceMagic)+1:], v4)
		return header, true
	}
	if v6 := ip.To16(); v6 != nil {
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
