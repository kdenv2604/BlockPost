// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	statusReady          = byte(0)
	statusUnavailable    = byte(1)
	statusRejected       = byte(2)
	maximumConnections   = 32
	handshakeTimeout     = 5 * time.Second
	openStreamTimeout    = 10 * time.Second
	bridgeConnectTimeout = 5 * time.Second
	finishGrace          = 2 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !run(ctx, os.Args[1:]) {
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) bool {
	if len(args) != 0 && args[0] == "generate-carrier-cert" {
		if err := generateCarrierCertificate(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return false
		}
		return true
	}
	if handled, ok := runInnerProcess(ctx, args); handled {
		return ok
	}
	if handled, ok := runStreamTransport(ctx, args); handled {
		return ok
	}
	if len(args) != 0 && args[0] == "dial-inner" {
		if len(args) != 3 || !validEndpoint(args[1]) ||
			(!validServerName(args[2]) && net.ParseIP(args[2]) == nil) {
			_ = writeStatus(os.Stdout, statusRejected)
			fmt.Fprintln(os.Stderr, "QUIC dial configuration rejected")
			return false
		}
		security := innerClientTLSConfig(args[2])
		security.ServerName = args[2]
		return dial(ctx, args[1], security, os.Stdin, os.Stdout)
	}
	if len(args) != 5 || args[0] != "serve-inner" || !validEndpoint(args[1]) ||
		!filepath.IsAbs(args[2]) || !filepath.IsAbs(args[3]) || !filepath.IsAbs(args[4]) {
		fmt.Fprintln(os.Stderr, "QUIC usage: serve-inner <udpHost:port> <absolutePrivateBridgeUnixSocket> <absoluteCertificatePEM> <absolutePrivateKeyPEM> | dial-inner <udpHost:port> <TLS-server-name>")
		return false
	}
	if err := serve(ctx, args[1], args[2], args[3], args[4], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	return true
}

func validEndpoint(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || strings.ContainsAny(host, " \r\n\t") {
		return false
	}
	value, err := strconv.ParseUint(port, 10, 16)
	return err == nil && value != 0
}

func validServerName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		// Единственная группа обязательна для внешнего и внутреннего TLS.
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		VerifyConnection:       verifyPQTLS,
		NextProtos:             []string{innerProtocol},
		SessionTicketsDisabled: true,
	}
}

func quicConfig(server bool) *quic.Config {
	config := &quic.Config{
		HandshakeIdleTimeout:           handshakeTimeout,
		MaxIdleTimeout:                 90 * time.Second,
		InitialStreamReceiveWindow:     256 * 1024,
		MaxStreamReceiveWindow:         1024 * 1024,
		InitialConnectionReceiveWindow: 256 * 1024,
		MaxConnectionReceiveWindow:     1024 * 1024,
		MaxIncomingStreams:             -1,
		MaxIncomingUniStreams:          -1,
		KeepAlivePeriod:                30 * time.Second,
	}
	if server {
		config.MaxIncomingStreams = 1
		// Completion does not give the peer credit for a second stream.
		config.RequireStreamCreditRelease = true
	}
	return config
}

func writeStatus(output io.Writer, status byte) error {
	n, err := output.Write([]byte{status})
	if err == nil && n != 1 {
		return io.ErrShortWrite
	}
	return err
}

func dial(ctx context.Context, address string, security *tls.Config, input, output *os.File) bool {
	connecting, cancel := context.WithTimeout(ctx, handshakeTimeout)
	conn, err := quic.DialAddr(connecting, address, security, quicConfig(false))
	cancel()
	if err != nil {
		status := statusRejected
		if unavailable(err) {
			status = statusUnavailable
		}
		_ = writeStatus(output, status)
		fmt.Fprintln(os.Stderr, "QUIC dial failed before readiness")
		return false
	}
	defer conn.CloseWithError(0, "")
	// An authenticated peer that cannot open the required stream is a protocol failure.
	opening, cancel := context.WithTimeout(ctx, openStreamTimeout)
	stream, err := conn.OpenStreamSync(opening)
	cancel()
	if err != nil {
		_ = writeStatus(output, statusRejected)
		fmt.Fprintln(os.Stderr, "QUIC stream could not open")
		return false
	}
	if err := writeStatus(output, statusReady); err != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.CloseWithError(0, "")
		_ = input.Close()
		_ = output.Close()
	})
	defer stop()

	sent := make(chan error, 1)
	go func() {
		_, err := io.Copy(stream, input)
		if err == nil {
			err = stream.Close()
		} else {
			stream.CancelWrite(1)
			stream.CancelRead(1)
		}
		sent <- err
	}()
	_, err = io.Copy(output, stream)
	// EOF on stdout reports only the receive half-close. Stdin can still send.
	_ = output.Close()
	if err != nil {
		_ = input.Close()
		if ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "QUIC stream receive failed")
		}
		return ctx.Err() != nil
	}
	select {
	case err := <-sent:
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "QUIC stream send failed")
			return false
		}
		waitForFinish(ctx, conn)
		return true
	case <-conn.Context().Done():
		_ = input.Close()
		return ctx.Err() != nil || cleanPeerClose(context.Cause(conn.Context()))
	case <-ctx.Done():
		return true
	}
}

func unavailable(err error) bool {
	var transport *quic.TransportError
	var application *quic.ApplicationError
	var version *quic.VersionNegotiationError
	if errors.As(err, &transport) || errors.As(err, &application) || errors.As(err, &version) ||
		errors.Is(err, errInvalidInnerCertificate) || errors.Is(err, errInvalidPQTLS) {
		return false
	}
	// quic-go может вернуть таймаут ожидания пакетов ещё до завершения рукопожатия.
	var idle *quic.IdleTimeoutError
	var handshake *quic.HandshakeTimeoutError
	var dns *net.DNSError
	return errors.As(err, &idle) || errors.As(err, &handshake) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.As(err, &dns) && dns.Timeout()
}

func cleanPeerClose(err error) bool {
	var application *quic.ApplicationError
	return errors.As(err, &application) && application.ErrorCode == 0
}

func serve(ctx context.Context, address, bridge, certPath, keyPath string, output io.Writer) error {
	if !validBridge(bridge) {
		return errors.New("QUIC requires a local socket in the Gateway's protected directory")
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return errors.New("QUIC server TLS identity could not load")
	}
	security := tlsConfig()
	if err := validateInnerCertificateChain(certificate.Certificate, time.Now()); err != nil {
		return err
	}
	certificate.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.MLDSA87}
	security.Certificates = []tls.Certificate{certificate}
	packet, err := net.ListenPacket("udp", address)
	if err != nil {
		return errors.New("QUIC UDP listener could not start")
	}
	defer packet.Close()
	var workers sync.WaitGroup
	defer workers.Wait()
	transport := &quic.Transport{
		Conn:                packet,
		VerifySourceAddress: func(net.Addr) bool { return true },
	}
	defer transport.Close()
	listener, err := transport.Listen(security, quicConfig(true))
	if err != nil {
		return errors.New("QUIC listener could not start")
	}
	defer listener.Close()
	if err := writeStatus(output, statusReady); err != nil {
		return errors.New("QUIC listener readiness could not be reported")
	}
	active := make(chan struct{}, maximumConnections)
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("QUIC listener stopped accepting connections")
		}
		// Последующая миграция QUIC не меняет адрес для допуска к внутреннему TLS.
		header, ok := innerSourceHeader(conn.RemoteAddr())
		if !ok {
			_ = conn.CloseWithError(1, "invalid bridge source")
			continue
		}
		select {
		case active <- struct{}{}:
			workers.Go(func() {
				defer func() { <-active }()
				bridgeConnection(ctx, conn, bridge, header[:])
			})
		default:
			_ = conn.CloseWithError(1, "connection limit reached")
		}
	}
}

func validBridge(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	socket, err := os.Lstat(path)
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		return false
	}
	directory, err := os.Lstat(filepath.Dir(path))
	// On Windows the Gateway creates the socket directory with a service-only DACL.
	return err == nil && directory.IsDir() && (runtime.GOOS == "windows" || directory.Mode().Perm()&0o077 == 0)
}

func bridgeConnection(ctx context.Context, conn *quic.Conn, bridge string, sourceHeader []byte) {
	defer conn.CloseWithError(0, "")
	opening, cancel := context.WithTimeout(ctx, openStreamTimeout)
	stream, err := conn.AcceptStream(opening)
	cancel()
	if err != nil {
		return
	}
	dialer := net.Dialer{Timeout: bridgeConnectTimeout}
	local, err := dialer.DialContext(ctx, "unix", bridge)
	if err != nil {
		_ = conn.CloseWithError(1, "bridge unavailable")
		return
	}
	socket := local.(*net.UnixConn)
	defer socket.Close()
	if err := writeInnerSourceHeader(socket, sourceHeader); err != nil {
		_ = conn.CloseWithError(1, "bridge source unavailable")
		return
	}
	stop := context.AfterFunc(conn.Context(), func() { _ = socket.Close() })
	defer stop()
	stop = context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()

	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(socket, stream)
		if err == nil {
			err = socket.CloseWrite()
		}
		done <- err
	}()
	go func() {
		_, err := io.Copy(stream, socket)
		if err == nil {
			err = stream.Close()
		}
		done <- err
	}()
	failed := false
	for range 2 {
		if err := <-done; err != nil && !failed {
			failed = true
			_ = socket.Close()
			_ = conn.CloseWithError(1, "bridge interrupted")
		}
	}
	if !failed {
		waitForFinish(ctx, conn)
	}
}

func waitForFinish(ctx context.Context, conn *quic.Conn) {
	// Stream.Close queues FIN. Closing the QUIC connection immediately would
	// discard bytes that were still waiting to go out or be retransmitted.
	timer := time.NewTimer(finishGrace)
	defer timer.Stop()
	select {
	case <-conn.Context().Done():
	case <-ctx.Done():
	case <-timer.C:
	}
}
