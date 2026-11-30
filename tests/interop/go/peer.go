// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Interoperability peer for tests/interop/matrix.py (#53): Go's crypto/tls as a TLS 1.3 client or
// server. Go does not let TLS 1.3 suites be chosen (it picks AES-GCM or ChaCha20-Poly1305 by the
// hardware); the group is chosen with -group.
//
//	peer -mode server -cert cert.pem -key key.pem [-group x25519|p256]   prints its port, serves until stdin closes
//	peer -mode client -addr 127.0.0.1:port -ca cert.pem [-group ...]      GET /, prints the negotiation and the status line
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

func config(group string) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	switch group {
	case "x25519":
		c.CurvePreferences = []tls.CurveID{tls.X25519}
	case "p256":
		c.CurvePreferences = []tls.CurveID{tls.CurveP256}
	case "":
	default:
		fmt.Fprintln(os.Stderr, "unknown group", group)
		os.Exit(2)
	}
	return c
}

func describe(s tls.ConnectionState) string {
	return fmt.Sprintf("suite=%s group=%s", tls.CipherSuiteName(s.CipherSuite), s.CurveID)
}

func serve(conn net.Conn) {
	defer conn.Close()
	t := conn.(*tls.Conn)
	if err := t.Handshake(); err != nil {
		fmt.Fprintln(os.Stderr, "handshake:", err)
		return
	}
	fmt.Fprintln(os.Stderr, describe(t.ConnectionState()))
	reader := bufio.NewReader(t)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" {
			break
		}
	}
	io.WriteString(t, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
}

func main() {
	mode := flag.String("mode", "client", "client or server")
	addr := flag.String("addr", "127.0.0.1:0", "address to connect to or listen on")
	certFile := flag.String("cert", "", "server certificate (PEM)")
	keyFile := flag.String("key", "", "server key (PEM)")
	caFile := flag.String("ca", "", "client: the server's certificate, trusted as a root")
	group := flag.String("group", "", "x25519 or p256")
	flag.Parse()
	c := config(*group)
	if *mode == "server" {
		pair, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		c.Certificates = []tls.Certificate{pair}
		listener, err := tls.Listen("tcp", *addr, c)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Println(listener.Addr().(*net.TCPAddr).Port)
		go func() {
			io.Copy(io.Discard, os.Stdin) // until standard input closes
			listener.Close()
		}()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	c.RootCAs = roots
	c.ServerName = "localhost"
	conn, err := tls.Dial("tcp", *addr, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close()
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(describe(conn.ConnectionState()))
	fmt.Println(strings.TrimSpace(status))
	if !strings.Contains(status, " 200 ") {
		os.Exit(1)
	}
}
