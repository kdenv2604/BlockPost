package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseOptionsRejectsMalformedInputs(t *testing.T) {
	for _, args := range [][]string{
		{"example.test", "443"},
		{"--", "https://example.test", "443"},
		{"--", "example.test", "0"},
		{"--", "example.test", "65536"},
		{"--loopback-port", "", "--", "example.test", "443"},
		{"--root-pem", "", "--", "example.test", "443"},
		{"--root-der", "not-base64", "--", "example.test", "443"},
		{"--root-pem", "ca.pem", "--root-der", "YWJj", "--", "example.test", "443"},
		{"--root-pem", "ca.pem", "--verify-peer-chain", "--", "example.test", "443"},
		{"--root-der", "YWJj", "--verify-peer-chain", "--", "example.test", "443"},
		{"--client-cert", "client.pem", "--", "example.test", "443"},
		{"--server-cert-sha256", "00", "--", "example.test", "443"},
	} {
		if _, valid := parseOptions(args); valid {
			t.Errorf("unexpectedly accepted %q", args)
		}
	}
}

func TestPeerChainApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	chain := []*x509.Certificate{{Raw: []byte{1, 2}}, {Raw: []byte{3, 4}}}
	stdin := bytes.NewReader([]byte{1, 0, 255})
	var stderr bytes.Buffer
	if err := approvePeerChain(ctx, stdin, &stderr, chain); err != nil {
		t.Fatal(err)
	}
	if stderr.String() != "RUSAR_GO_TLS_CHAIN AQI=,AwQ=\n" || stdin.Len() != 2 {
		t.Fatalf("invalid control exchange: message=%q remaining=%d", stderr.String(), stdin.Len())
	}
	for _, input := range [][]byte{nil, {0}, {'1'}} {
		if err := approvePeerChain(ctx, bytes.NewReader(input), io.Discard, chain); err != errPeerChain {
			t.Fatalf("accepted invalid verdict %q", input)
		}
	}
	oversize := []*x509.Certificate{{Raw: make([]byte, maxCertificateBytes+1)}}
	stderr.Reset()
	if err := approvePeerChain(ctx, stdin, &stderr, oversize); err != errPeerChain || stderr.Len() != 0 || stdin.Len() != 2 {
		t.Fatal("oversize chain entered the control exchange")
	}
}

func TestProtectedDuplexStream(t *testing.T) {
	const host = "bridge.test"
	ca, caKey := makeCertificate(t, "test CA", 1, nil, nil, 0)
	otherCA, _ := makeCertificate(t, "alternate test CA", 2, nil, nil, 0)
	server, serverKey := makeCertificate(t, host, 3, ca, caKey, x509.ExtKeyUsageServerAuth)
	client, clientKey := makeCertificate(t, "bridge client", 4, ca, caKey, x509.ExtKeyUsageClientAuth)
	caPool := x509.NewCertPool()
	caPool.AddCert(ca)
	serverConfig := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{server.Raw}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
	}
	leafHash := sha256.Sum256(server.Raw)
	correctPin := hex.EncodeToString(leafHash[:])
	wrongPin := strings.Repeat("00", sha256.Size)
	rootDER := base64.StdEncoding.EncodeToString(ca.Raw)
	wrongRootDER := base64.StdEncoding.EncodeToString(otherCA.Raw)
	keyBytes, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	files := t.TempDir()
	caPath := writePEM(t, files, "root.pem", "CERTIFICATE", ca.Raw)
	certPath := writePEM(t, files, "client.pem", "CERTIFICATE", client.Raw)
	keyPath := writePEM(t, files, "client.key", "PRIVATE KEY", keyBytes)
	request := bytes.Repeat([]byte{0, 1, 255, 128}, 16385)
	reply := append([]byte{42, 255}, request...)

	for _, test := range []struct {
		name        string
		host        string
		root        []string
		pin         string
		includeCert bool
		oldTLS      bool
		wantFailure string
	}{
		{"pinned DER mTLS", host, []string{"--root-der", rootDER}, correctPin, true, false, ""},
		{"PEM mTLS", host, []string{"--root-pem", caPath}, "", true, false, ""},
		{"wrong root with correct pin", host, []string{"--root-der", wrongRootDER}, correctPin, true, false, "handshake"},
		{"wrong host with correct pin", "other.test", []string{"--root-der", rootDER}, correctPin, true, false, "handshake"},
		{"wrong pin", host, []string{"--root-der", rootDER}, wrongPin, true, false, "server-pin"},
		{"TLS 1.2 only", host, []string{"--root-der", rootDER}, correctPin, true, true, "handshake"},
		{"missing mTLS identity", host, []string{"--root-der", rootDER}, correctPin, false, false, "mtls"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := serverConfig.Clone()
			if test.oldTLS {
				config.MaxVersion = tls.VersionTLS12
			}
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			serverResult := make(chan error, 1)
			go func() {
				serverResult <- serveTestExchange(listener, config, host, request, reply)
			}()

			args := append([]string{"--loopback-port", fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)}, test.root...)
			if test.pin != "" {
				args = append(args, "--server-cert-sha256", test.pin)
			}
			if test.includeCert {
				args = append(args, "--client-cert", certPath, "--client-key", keyPath)
			}
			settings, valid := parseOptions(append(args, "--", test.host, "443"))
			if !valid {
				t.Fatal("test options did not parse")
			}
			var stdout, stderr bytes.Buffer
			failure := run(settings, bytes.NewReader(request), &stdout, &stderr)
			serverError := <-serverResult
			if test.wantFailure == "" {
				if failure != "" || serverError != nil || stderr.String() != readyLine+"\n" || !bytes.Equal(stdout.Bytes(), reply) {
					t.Fatalf("duplex transaction failed: stage=%q peer=%v readiness=%q response bytes=%d", failure, serverError, stderr.String(), stdout.Len())
				}
				return
			}
			if test.wantFailure == "mtls" {
				// A TLS 1.3 client can finish its handshake just before the peer rejects its certificate.
				if serverError == nil || failure == "" || stdout.Len() != 0 {
					t.Fatalf("server requiring client identity did not fail closed: stage=%q peer=%v", failure, serverError)
				}
				return
			}
			if failure != test.wantFailure || stdout.Len() != 0 || stderr.Len() != 0 {
				t.Fatalf("expected pre-ready failure %q, got %q and readiness %q", test.wantFailure, failure, stderr.String())
			}
		})
	}
}

func serveTestExchange(listener net.Listener, config *tls.Config, name string, request, reply []byte) error {
	connection, err := listener.Accept()
	if err != nil {
		return err
	}
	secure := tls.Server(connection, config)
	defer secure.Close()
	if err := secure.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if err := secure.Handshake(); err != nil {
		return err
	}
	state := secure.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.DidResume || state.ServerName != name || len(state.PeerCertificates) != 1 {
		return fmt.Errorf("unexpected negotiated TLS session")
	}
	got, err := io.ReadAll(secure)
	if err != nil || !bytes.Equal(got, request) {
		return fmt.Errorf("unexpected upload: bytes=%d error=%v", len(got), err)
	}
	_, err = secure.Write(reply)
	return err
}

func makeCertificate(t *testing.T, name string, serial int64, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, usage x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Minute),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if parent == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, parentKey = template, key
	} else {
		template.DNSNames = []string{name}
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func writePEM(t *testing.T, directory, file, label string, der []byte) string {
	t.Helper()
	path := filepath.Join(directory, file)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
