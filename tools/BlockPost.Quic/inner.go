// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	innerProtocol         = "blockpost-inner-stream/2"
	innerSourceMagic      = "BPI1"
	innerSourceHeaderSize = len(innerSourceMagic) + 1 + net.IPv6len
)

var errInvalidInnerCertificate = errors.New("BlockPost transport requires a valid ML-DSA-87 certificate chain")
var errInvalidPQTLS = errors.New("BlockPost transport requires a fresh TLS 1.3 connection using MLKEM1024")

func verifyPQTLS(state tls.ConnectionState) error {
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.MLKEM1024 || state.DidResume {
		return errInvalidPQTLS
	}
	return nil
}

func innerClientTLSConfig(name string) *tls.Config {
	security := tlsConfig()
	// Этот режим явно проверяет SAN и подпись самоподписанного сертификата или цепочку доверия.
	// Идентификацию шлюза выполняет отдельное взаимное TLS-рукопожатие внутри потока.
	security.InsecureSkipVerify = true
	security.VerifyConnection = func(state tls.ConnectionState) error {
		if err := verifyPQTLS(state); err != nil {
			return err
		}
		return validateConfiguredCarrierCertificates(state.PeerCertificates, name, net.ParseIP(name) != nil)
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
	roots, err := configuredCarrierRoots()
	if err != nil {
		return err
	}
	return validateCarrierCertificates(certificates, "", now, roots, true)
}

func validateConfiguredCarrierCertificates(certificates []*x509.Certificate, name string, allowUntrustedSelfSigned bool) error {
	roots, err := configuredCarrierRoots()
	if err != nil {
		return err
	}
	return validateCarrierCertificates(certificates, name, time.Now(), roots, allowUntrustedSelfSigned && roots == nil)
}

func configuredCarrierRoots() (*x509.CertPool, error) {
	const maxBundle = 256 * 1024
	path := os.Getenv("BLOCKPOST_PQ_CA_FILE")
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) {
		return nil, errInvalidInnerCertificate
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errInvalidInnerCertificate
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBundle+1))
	if err != nil || len(data) > maxBundle {
		return nil, errInvalidInnerCertificate
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, errInvalidInnerCertificate
	}
	roots := x509.NewCertPool()
	for len(data) != 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errInvalidInnerCertificate
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errInvalidInnerCertificate
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !isPQCertificate(certificate) {
			return nil, errInvalidInnerCertificate
		}
		roots.AddCert(certificate)
		data = bytes.TrimSpace(rest)
	}
	return roots, nil
}

func validateCarrierCertificates(certificates []*x509.Certificate, name string, now time.Time, roots *x509.CertPool,
	allowUntrustedSelfSigned bool) error {
	if len(certificates) == 0 {
		return errInvalidInnerCertificate
	}
	for _, certificate := range certificates {
		if !isPQCertificate(certificate) {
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
			if !isPQCertificate(certificate) {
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

func isPQCertificate(certificate *x509.Certificate) bool {
	return certificate != nil && certificate.SignatureAlgorithm == x509.MLDSA87 && isPQPublicKey(certificate.PublicKey)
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
