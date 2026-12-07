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
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	pqInnerALPN      = "blockpost-inner/2"
	pqCertificateDNS = "blockpost-gateway.invalid"
	pqIdentityMagic  = "BPI2"
	pqProofMagic     = "BPP2"
	pqProofDomain    = "BlockPost peer authentication v2"
	pqExporterLabel  = "EXPORTER-Channel-Binding"
	pqExporterSize   = 32
	pqMaxPrivateDER  = 512
	pqClientRole     = byte(1)
	pqServerRole     = byte(2)
	pqProofHeader    = len(pqProofMagic) + 1
	pqProofSize      = pqProofHeader + mldsa65.PublicKeySize + mldsa65.SignatureSize
)

var errPQIdentity = errors.New("BlockPost hybrid identity rejected")

type pqIdentity struct {
	signing       *ecdsa.PrivateKey
	signingSPKI   []byte
	quantumSign   *mldsa65.PrivateKey
	quantumPublic []byte
}

func readPQIdentity(input io.Reader) (*pqIdentity, error) {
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
	var seed [mldsa65.SeedSize]byte
	defer clear(seed[:])
	if _, err := io.ReadFull(input, der); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(input, seed[:]); err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errPQIdentity
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P384() {
		return nil, errPQIdentity
	}
	return newPQIdentity(key, &seed)
}

func newPQIdentity(key *ecdsa.PrivateKey, seed *[mldsa65.SeedSize]byte) (*pqIdentity, error) {
	if key == nil || key.Curve != elliptic.P384() || seed == nil {
		return nil, errPQIdentity
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	public, private := mldsa65.NewKeyFromSeed(seed)
	return &pqIdentity{key, spki, private, public.Bytes()}, nil
}

func encodePQIdentity(signingSPKI, quantumPublic []byte) []byte {
	out := make([]byte, 0, len(pqIdentityMagic)+2+len(signingSPKI)+len(quantumPublic))
	out = append(out, pqIdentityMagic...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(signingSPKI)))
	out = append(out, signingSPKI...)
	return append(out, quantumPublic...)
}

func (i *pqIdentity) publicBytes() []byte {
	return encodePQIdentity(i.signingSPKI, i.quantumPublic)
}

func (i *pqIdentity) tlsConfig(server bool) (*tls.Config, error) {
	now := time.Now()
	var serial [16]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return nil, err
	}
	serial[0] |= 1
	template := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial[:]),
		Subject:               pkix.Name{CommonName: pqCertificateDNS},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		DNSNames:              []string{pqCertificateDNS},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &i.signing.PublicKey, i.signing)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{pqInnerALPN},
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: i.signing}},
		VerifyConnection: func(state tls.ConnectionState) error {
			_, err := verifyPQCertificate(state.PeerCertificates, server)
			return err
		},
	}
	if server {
		// Внутренний сертификат самоподписанный. Проверку выполняет VerifyConnection,
		// а рукопожатие TLS проверяет подпись CertificateVerify.
		config.ClientAuth = tls.RequireAnyClientCert
	} else {
		config.ServerName = pqCertificateDNS
		config.InsecureSkipVerify = true // VerifyConnection проверяет сертификат, допуск требует обе подписи.
	}
	return config, nil
}

func verifyPQCertificate(chain []*x509.Certificate, server bool) ([]byte, error) {
	if len(chain) != 1 {
		return nil, errPQIdentity
	}
	cert := chain[0]
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() || cert.IsCA || !cert.BasicConstraintsValid ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature || cert.SignatureAlgorithm != x509.ECDSAWithSHA384 ||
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
	return x509.MarshalPKIXPublicKey(key)
}

func pqAuthenticate(ctx context.Context, conn *tls.Conn, identity *pqIdentity, server bool) ([]byte, error) {
	// После рукопожатия подпись ML-DSA остаётся ограничена тем же дедлайном.
	// Отмена должна прерывать и чтение, и запись даже без дедлайна у вызывающего.
	cancelled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		close(cancelled)
	})
	defer func() {
		if !stop() {
			<-cancelled
		}
		_ = conn.SetDeadline(time.Time{})
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if state.DidResume || state.Version != tls.VersionTLS13 ||
		state.CurveID != tls.X25519MLKEM768 || state.NegotiatedProtocol != pqInnerALPN {
		return nil, errPQIdentity
	}
	peerSPKI, err := verifyPQCertificate(state.PeerCertificates, server)
	if err != nil {
		return nil, err
	}
	binding, err := state.ExportKeyingMaterial(pqExporterLabel, nil, pqExporterSize)
	if err != nil {
		return nil, err
	}

	var quantumPublic []byte
	if server {
		quantumPublic, err = readPQProof(conn, pqClientRole, binding, peerSPKI, identity.signingSPKI)
		if err == nil {
			err = writePQProof(conn, identity, pqServerRole, binding, peerSPKI)
		}
	} else {
		err = writePQProof(conn, identity, pqClientRole, binding, peerSPKI)
		if err == nil {
			quantumPublic, err = readPQProof(conn, pqServerRole, binding, peerSPKI, identity.signingSPKI)
		}
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return encodePQIdentity(peerSPKI, quantumPublic), nil
}

func pqProofMessage(role byte, binding, senderSPKI, receiverSPKI, quantumPublic []byte) []byte {
	// Привязка RFC 9266 относится к этому сеансу. Роль и оба SPKI
	// запрещают отражение и выдачу подписи за удостоверение другого узла.
	out := make([]byte, 0, 1+len(binding)+4+len(senderSPKI)+len(receiverSPKI)+len(quantumPublic))
	out = append(out, role)
	out = append(out, binding...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(senderSPKI)))
	out = append(out, senderSPKI...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(receiverSPKI)))
	out = append(out, receiverSPKI...)
	return append(out, quantumPublic...)
}

func writePQProof(output io.Writer, identity *pqIdentity, role byte, binding, receiverSPKI []byte) error {
	var frame [pqProofSize]byte
	copy(frame[:], pqProofMagic)
	frame[len(pqProofMagic)] = role
	copy(frame[pqProofHeader:], identity.quantumPublic)
	message := pqProofMessage(role, binding, identity.signingSPKI, receiverSPKI, identity.quantumPublic)
	if err := mldsa65.SignTo(identity.quantumSign, message, []byte(pqProofDomain), true,
		frame[pqProofHeader+mldsa65.PublicKeySize:]); err != nil {
		return err
	}
	return writePQFrame(output, frame[:])
}

func readPQProof(input io.Reader, role byte, binding, senderSPKI, receiverSPKI []byte) ([]byte, error) {
	var frame [pqProofSize]byte
	if _, err := io.ReadFull(input, frame[:]); err != nil {
		return nil, err
	}
	if string(frame[:len(pqProofMagic)]) != pqProofMagic || frame[len(pqProofMagic)] != role {
		return nil, errPQIdentity
	}
	publicBytes := frame[pqProofHeader : pqProofHeader+mldsa65.PublicKeySize]
	var public mldsa65.PublicKey
	if err := public.UnmarshalBinary(publicBytes); err != nil {
		return nil, errPQIdentity
	}
	message := pqProofMessage(role, binding, senderSPKI, receiverSPKI, publicBytes)
	if !mldsa65.Verify(&public, message, []byte(pqProofDomain), frame[pqProofHeader+mldsa65.PublicKeySize:]) {
		return nil, errPQIdentity
	}
	return publicBytes, nil
}

func writePQFrame(output io.Writer, frame []byte) error {
	written, err := output.Write(frame)
	if err == nil && written != len(frame) {
		err = io.ErrShortWrite
	}
	return err
}
