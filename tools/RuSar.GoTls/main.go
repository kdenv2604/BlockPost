// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0
// Adapted from RU-SAR with the cached Windows chain mode removed.

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	readyLine           = "RUSAR_GO_TLS_READY"
	setupTime           = 15 * time.Second
	maxPeerCertificates = 8
	maxCertificateBytes = 8192
)

var (
	errServerPin = errors.New("server certificate pin mismatch")
	errPeerChain = errors.New("peer chain was not approved")
)

type options struct {
	rootPEM         string
	rootDER         []byte
	clientCert      string
	clientKey       string
	serverPin       []byte
	network         string
	address         string
	serverName      string
	verifyPeerChain bool
}

func main() {
	settings, valid := parseOptions(os.Args[1:])
	if !valid {
		fmt.Fprintln(os.Stderr, "RUSAR_GO_TLS_ERROR usage")
		os.Exit(2)
	}
	if failure := run(settings, os.Stdin, os.Stdout, os.Stderr); failure != "" {
		fmt.Fprintln(os.Stderr, "RUSAR_GO_TLS_ERROR", failure)
		os.Exit(1)
	}
}

func parseOptions(args []string) (options, bool) {
	var settings options
	var rootDER, pin, loopbackPort string
	var ipv4Only bool
	flags := flag.NewFlagSet("RuSar.GoTls", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&settings.rootPEM, "root-pem", "", "")
	flags.StringVar(&rootDER, "root-der", "", "")
	flags.StringVar(&settings.clientCert, "client-cert", "", "")
	flags.StringVar(&settings.clientKey, "client-key", "", "")
	flags.StringVar(&pin, "server-cert-sha256", "", "")
	flags.BoolVar(&ipv4Only, "ipv4-only", false, "")
	flags.StringVar(&loopbackPort, "loopback-port", "", "")
	flags.BoolVar(&settings.verifyPeerChain, "verify-peer-chain", false, "")
	if len(args) < 3 || args[len(args)-3] != "--" || flags.Parse(args) != nil || flags.NArg() != 2 {
		return options{}, false
	}
	emptyFlag := false
	flags.Visit(func(selected *flag.Flag) {
		emptyFlag = emptyFlag || selected.Value.String() == ""
	})
	if emptyFlag || (settings.clientCert == "") != (settings.clientKey == "") ||
		(settings.rootPEM != "" && rootDER != "") ||
		(settings.verifyPeerChain && (settings.rootPEM != "" || rootDER != "")) {
		return options{}, false
	}
	if rootDER != "" {
		der, err := base64.StdEncoding.Strict().DecodeString(rootDER)
		if err != nil || len(der) == 0 {
			return options{}, false
		}
		settings.rootDER = der
	}
	if pin != "" {
		fingerprint, err := hex.DecodeString(pin)
		if err != nil || len(fingerprint) != sha256.Size {
			return options{}, false
		}
		settings.serverPin = fingerprint
	}

	host, port := flags.Arg(0), flags.Arg(1)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" || strings.ContainsAny(host, "[]/\\ \t\r\n\x00") || !validPort(port) {
		return options{}, false
	}

	settings.serverName = host
	if address, err := netip.ParseAddr(host); err == nil {
		settings.serverName = address.WithZone("").String()
	} else if strings.Contains(host, ":") {
		return options{}, false
	}

	settings.network = "tcp"
	settings.address = net.JoinHostPort(host, port)
	if ipv4Only || loopbackPort != "" {
		settings.network = "tcp4"
	}
	if loopbackPort != "" {
		if !validPort(loopbackPort) {
			return options{}, false
		}
		// The loopback connection still validates the certificate against the original host.
		settings.address = net.JoinHostPort("127.0.0.1", loopbackPort)
	}
	return settings, true
}

func validPort(value string) bool {
	port, err := strconv.ParseUint(value, 10, 16)
	return err == nil && port > 0
}

func tlsSettings(settings options, approve func([]*x509.Certificate) error) (*tls.Config, string) {
	config := &tls.Config{
		ServerName:             settings.serverName,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	if settings.rootPEM != "" {
		pem, err := os.ReadFile(settings.rootPEM)
		if err != nil {
			return nil, "root"
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, "root"
		}
	} else if settings.rootDER != nil {
		cert, err := x509.ParseCertificate(settings.rootDER)
		if err != nil {
			return nil, "root"
		}
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AddCert(cert)
	}
	if settings.clientCert != "" {
		identity, err := tls.LoadX509KeyPair(settings.clientCert, settings.clientKey)
		if err != nil {
			return nil, "client-identity"
		}
		config.Certificates = []tls.Certificate{identity}
	}
	if settings.serverPin != nil || approve != nil {
		var pin [sha256.Size]byte
		copy(pin[:], settings.serverPin)
		// VerifyConnection runs after Go has checked the chain and host name.
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if settings.serverPin != nil && (len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin) {
				return errServerPin
			}
			if approve != nil {
				return approve(state.PeerCertificates)
			}
			return nil
		}
	}
	return config, ""
}

func run(settings options, stdin io.Reader, stdout, stderr io.Writer) string {
	ctx, cancel := context.WithTimeout(context.Background(), setupTime)
	defer cancel()
	var approve func([]*x509.Certificate) error
	if settings.verifyPeerChain {
		approve = func(chain []*x509.Certificate) error {
			return approvePeerChain(ctx, stdin, stderr, chain)
		}
	}
	config, failure := tlsSettings(settings, approve)
	if failure != "" {
		return failure
	}

	dialer := net.Dialer{}
	connection, err := dialer.DialContext(ctx, settings.network, settings.address)
	if err != nil {
		return "connect"
	}
	secure := tls.Client(connection, config)
	defer secure.Close()
	if err := secure.HandshakeContext(ctx); err != nil {
		if errors.Is(err, errServerPin) {
			return "server-pin"
		}
		if errors.Is(err, errPeerChain) {
			return "peer-chain"
		}
		return "handshake"
	}
	cancel()
	if _, err := fmt.Fprintln(stderr, readyLine); err != nil {
		return "ready"
	}
	return pump(secure, stdin, stdout)
}

func approvePeerChain(ctx context.Context, stdin io.Reader, stderr io.Writer, chain []*x509.Certificate) error {
	if len(chain) == 0 || len(chain) > maxPeerCertificates {
		return errPeerChain
	}
	encoded := make([]string, len(chain))
	for i, certificate := range chain {
		if len(certificate.Raw) == 0 || len(certificate.Raw) > maxCertificateBytes {
			return errPeerChain
		}
		encoded[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}
	// While the handshake waits for the parent, there is no application reader of stdin.
	// The goroutine keeps the handshake deadline active while the parent checks the chain.
	decision := make(chan bool, 1)
	go func() {
		if _, err := fmt.Fprintln(stderr, "RUSAR_GO_TLS_CHAIN", strings.Join(encoded, ",")); err != nil {
			decision <- false
			return
		}
		var verdict [1]byte
		_, err := io.ReadFull(stdin, verdict[:])
		decision <- err == nil && verdict[0] == 1
	}()
	select {
	case approved := <-decision:
		if approved {
			return nil
		}
	case <-ctx.Done():
	}
	return errPeerChain
}

func pump(secure *tls.Conn, stdin io.Reader, stdout io.Writer) string {
	sendFailed := make(chan struct{})
	go func() {
		_, err := io.Copy(secure, stdin)
		if err == nil {
			err = secure.CloseWrite()
		}
		if err != nil {
			close(sendFailed)
			// Abort the socket to wake the receive loop on a broken upload.
			_ = secure.NetConn().Close()
		}
	}()

	if _, err := io.Copy(stdout, secure); err == nil {
		return ""
	}
	select {
	case <-sendFailed:
		return "send"
	default:
		return "receive"
	}
}
