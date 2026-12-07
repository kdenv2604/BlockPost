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
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	websocketProtocol = "http/1.1"
	websocketPath     = "/blockpost/v1/tunnel"
	forbiddenPage     = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="color-scheme" content="light dark"><title>403 Forbidden</title><style>html{color-scheme:light dark}body{text-align:center}@media(prefers-color-scheme:dark){html{background:#17191c;color:#f2f2f2}}</style><h1>BlockPost</h1><hr><h2>403 Forbidden</h2></html>`
)

func runStreamTransport(ctx context.Context, args []string) (handled, ok bool) {
	if len(args) == 0 {
		return false, false
	}
	switch args[0] {
	case "dial-tcp", "dial-wss":
		if len(args) != 3 || !validEndpoint(args[1]) ||
			(!validServerName(args[2]) && net.ParseIP(args[2]) == nil) {
			_ = writeStatus(os.Stdout, statusRejected)
			fmt.Fprintln(os.Stderr, "BlockPost stream dial configuration rejected")
			return true, false
		}
		protocol := innerProtocol
		if args[0] == "dial-wss" {
			protocol = websocketProtocol
		}
		return true, dialCarrierStream(ctx, args[1], args[2], protocol, os.Stdin, os.Stdout)
	case "serve-tcp", "serve-wss":
		if len(args) != 5 || !validEndpoint(args[1]) ||
			!filepath.IsAbs(args[2]) || !filepath.IsAbs(args[3]) || !filepath.IsAbs(args[4]) {
			fmt.Fprintln(os.Stderr, "BlockPost stream listener configuration rejected")
			return true, false
		}
		if err := serveCarrierStream(ctx, args[0], args[1], args[2], args[3], args[4], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, false
		}
		return true, true
	default:
		return false, false
	}
}

func dialCarrierStream(ctx context.Context, address, name, protocol string, input, output *os.File) bool {
	connecting, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	var dialer net.Dialer
	raw, err := dialer.DialContext(connecting, "tcp", address)
	if err != nil {
		return carrierDialFailed(ctx, output, true)
	}
	defer raw.Close()
	deadline, _ := connecting.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return carrierDialFailed(ctx, output, false)
	}

	security := tlsConfig()
	security.ServerName = name
	security.NextProtos = []string{protocol}
	// IP-узел может использовать самоподписанный сертификат с IP SAN. Для DNS
	// сохраняется проверка цепочки УЦ. Доверие к соседу подтверждает внутренний TLS.
	security.InsecureSkipVerify = true
	security.VerifyConnection = func(state tls.ConnectionState) error {
		if err := verifyHybridTLS(state); err != nil {
			return err
		}
		return validateCarrierCertificates(state.PeerCertificates, name, time.Now(), nil, net.ParseIP(name) != nil)
	}
	observed := &carrierHandshakeConn{Conn: raw}
	conn := tls.Client(observed, security)
	if err := conn.HandshakeContext(ctx); err != nil {
		// Таймаут без ответа разрешает резерв. Ошибки живого TLS-сеанса, включая
		// отсутствие общей группы и отказ сертификата, прекращают соединение.
		// Дедлайн сокета сохраняет ошибку TLS, даже если проверка совпала с таймаутом.
		return carrierDialFailed(ctx, output, !observed.received && errors.Is(err, os.ErrDeadlineExceeded))
	}
	if conn.ConnectionState().NegotiatedProtocol != protocol || raw.SetDeadline(time.Time{}) != nil {
		return carrierDialFailed(ctx, output, false)
	}
	cancel()
	if err := writeStatus(output, statusReady); err != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() {
		_ = raw.Close()
		_ = input.Close()
		_ = output.Close()
	})
	defer stop()

	sent := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, input)
		if err == nil {
			err = conn.CloseWrite()
		}
		if err != nil {
			_ = raw.Close()
		}
		sent <- err
	}()
	_, err = io.Copy(output, conn)
	// Закрытие stdout отмечает EOF от соседа, а stdin позволяет дописать остаток.
	_ = output.Close()
	if err != nil {
		_ = input.Close()
		return ctx.Err() != nil
	}
	select {
	case err := <-sent:
		return err == nil || ctx.Err() != nil
	case <-ctx.Done():
		return true
	}
}

type carrierHandshakeConn struct {
	net.Conn
	received bool
}

func (c *carrierHandshakeConn) Read(buffer []byte) (int, error) {
	count, err := c.Conn.Read(buffer)
	if count != 0 {
		c.received = true
	}
	return count, err
}

func carrierDialFailed(ctx context.Context, output io.Writer, unavailable bool) bool {
	status := statusRejected
	if unavailable && ctx.Err() == nil {
		status = statusUnavailable
	}
	_ = writeStatus(output, status)
	fmt.Fprintln(os.Stderr, "BlockPost stream dial failed before readiness")
	return false
}

func serveCarrierStream(ctx context.Context, command, address, bridge, certFile, keyFile string, output io.Writer) error {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load BlockPost stream TLS certificate: %w", err)
	}
	if err := validateInnerCertificateChain(certificate.Certificate, time.Now()); err != nil {
		return err
	}
	certificate.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384}
	security := tlsConfig()
	security.Certificates = []tls.Certificate{certificate}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	tracked := &carrierListener{Listener: listener, connections: make(map[*carrierConn]struct{})}
	defer tracked.Close()
	stop := context.AfterFunc(ctx, func() { _ = tracked.Close() })
	defer stop()
	if err := writeStatus(output, statusReady); err != nil {
		return err
	}
	if command == "serve-wss" {
		security.NextProtos = []string{websocketProtocol}
		return serveWSSCarrier(ctx, tracked, bridge, security)
	}
	return serveTCPCarrier(ctx, tracked, bridge, security)
}

func serveTCPCarrier(ctx context.Context, listener net.Listener, bridge string, security *tls.Config) error {
	var active sync.WaitGroup
	defer active.Wait()
	for {
		peer, err := listener.Accept()
		if err != nil {
			_ = listener.Close()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		active.Add(1)
		go func() {
			defer active.Done()
			defer peer.Close()
			conn := tls.Server(peer, security)
			handshake, cancel := context.WithTimeout(ctx, handshakeTimeout)
			err := conn.HandshakeContext(handshake)
			cancel()
			if err != nil || conn.ConnectionState().NegotiatedProtocol != innerProtocol {
				return
			}
			header, ok := innerSourceHeader(peer.RemoteAddr())
			if !ok {
				return
			}
			dialer := net.Dialer{Timeout: bridgeConnectTimeout}
			local, err := dialer.DialContext(ctx, "unix", bridge)
			if err != nil {
				return
			}
			defer local.Close()
			unix, ok := local.(*net.UnixConn)
			if !ok || writeInnerSourceHeader(unix, header[:]) != nil {
				return
			}
			relayTLSCarrier(conn, unix)
		}()
	}
}

func relayTLSCarrier(peer *tls.Conn, local *net.UnixConn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(peer, local); err == nil {
			if peer.CloseWrite() == nil {
				return
			}
		}
		_ = peer.NetConn().Close()
		_ = local.Close()
	}()
	if _, err := io.Copy(local, peer); err != nil || local.CloseWrite() != nil {
		_ = peer.NetConn().Close()
		_ = local.Close()
	}
	<-done
}

func serveWSSCarrier(ctx context.Context, listener net.Listener, bridge string, security *tls.Config) error {
	dialer := net.Dialer{Timeout: bridgeConnectTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", bridge)
		},
		DisableCompression:    true,
		ResponseHeaderTimeout: handshakeTimeout,
	}
	defer transport.CloseIdleConnections()
	target := &url.URL{Scheme: "http", Host: "blockpost.local"}
	reverse := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(target)
			request.Out.Host = request.In.Host
			// Rewrite удаляет исходные Forwarded и X-Forwarded-For. Здесь адрес
			// для журнала назначается только по фактическому TCP-соединению.
			request.SetXForwarded()
		},
	}
	server := &http.Server{
		ReadHeaderTimeout: handshakeTimeout,
		IdleTimeout:       handshakeTimeout,
		MaxHeaderBytes:    8192,
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodGet || request.RequestURI != websocketPath ||
				request.ContentLength != 0 || len(request.TransferEncoding) != 0 ||
				!strings.EqualFold(request.Header.Get("Upgrade"), "websocket") ||
				!hasHeaderToken(request.Header.Values("Connection"), "upgrade") {
				writeCarrierForbidden(writer)
				return
			}
			reverse.ServeHTTP(writer, request)
		}),
	}
	err := server.Serve(tls.NewListener(listener, security))
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func hasHeaderToken(values []string, token string) bool {
	for _, value := range values {
		for element := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(element), token) {
				return true
			}
		}
	}
	return false
}

func writeCarrierForbidden(writer http.ResponseWriter) {
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-D8bXthgdAsJv30tH/0azoOQYxKX9Ofl3S4+vlLdgu4g='")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(writer, forbiddenPage)
}

// HTTP после Upgrade передаёт соединение ReverseProxy. Обёртка удерживает
// лимит до конца туннеля и закрывает такие соединения при остановке помощника.
type carrierListener struct {
	net.Listener
	mu          sync.Mutex
	closed      bool
	connections map[*carrierConn]struct{}
}

func (l *carrierListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if !l.closed && len(l.connections) < maximumConnections {
			tracked := &carrierConn{Conn: conn, owner: l}
			l.connections[tracked] = struct{}{}
			l.mu.Unlock()
			return tracked, nil
		}
		l.mu.Unlock()
		_ = conn.Close()
	}
}

func (l *carrierListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	err := l.Listener.Close()
	for connection := range l.connections {
		_ = connection.Conn.Close()
	}
	clear(l.connections)
	return err
}

type carrierConn struct {
	net.Conn
	owner *carrierListener
}

func (c *carrierConn) Close() error {
	err := c.Conn.Close()
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	delete(c.owner.connections, c)
	return err
}
