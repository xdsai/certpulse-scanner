package hostscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

var errNoTLS = errors.New("no TLS on this port")

// allCipherSuites includes the ones Go considers insecure. The point is to read
// the certificate of whatever is there, old appliances included. No data is
// sent over the connection.
var allCipherSuites = func() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}()

// probe connects to addr and returns the leaf certificate it presents for the
// given name. An empty name sends no SNI.
func probe(ctx context.Context, addr, serverName string, timeout time.Duration) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = raw.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}

	_, port, _ := net.SplitHostPort(addr)
	if err := startTLS(raw, port); err != nil {
		return nil, err
	}

	// Taken from the callback, not from the finished connection: a server that
	// demands a client certificate ends the handshake with an error, but has
	// already shown its own certificate by then.
	var leaf *x509.Certificate
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true, // reading the certificate, not trusting it
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       allCipherSuites,
		VerifyPeerCertificate: func(certs [][]byte, _ [][]*x509.Certificate) error {
			if len(certs) == 0 {
				return errNoTLS
			}
			var err error
			leaf, err = x509.ParseCertificate(certs[0])
			return err
		},
	})
	err = conn.HandshakeContext(ctx)
	if leaf != nil {
		return leaf, nil
	}
	if err == nil {
		err = errNoTLS
	}
	return nil, err
}

// startTLS performs the plaintext upgrade for protocols that begin without TLS.
func startTLS(conn net.Conn, port string) error {
	switch port {
	case "25", "587", "2525":
		r := bufio.NewReader(conn)
		if _, err := readReply(r); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "EHLO certpulse.local\r\n"); err != nil {
			return err
		}
		caps, err := readReply(r)
		if err != nil {
			return err
		}
		if !strings.Contains(strings.ToUpper(caps), "STARTTLS") {
			return errNoTLS
		}
		if _, err := io.WriteString(conn, "STARTTLS\r\n"); err != nil {
			return err
		}
		reply, err := readReply(r)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(reply, "220") {
			return errNoTLS
		}
	case "143":
		r := bufio.NewReader(conn)
		if _, err := r.ReadString('\n'); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "a1 STARTTLS\r\n"); err != nil {
			return err
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(line, "a1 ") {
				if !strings.HasPrefix(line, "a1 OK") {
					return errNoTLS
				}
				return nil
			}
		}
	case "5432", "5433", "6432":
		// PostgreSQL SSLRequest: length 8, code 80877103.
		msg := make([]byte, 8)
		binary.BigEndian.PutUint32(msg[0:], 8)
		binary.BigEndian.PutUint32(msg[4:], 80877103)
		if _, err := conn.Write(msg); err != nil {
			return err
		}
		reply := make([]byte, 1)
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if reply[0] != 'S' {
			return errNoTLS
		}
	}
	return nil
}

// readReply reads one SMTP reply, which may span lines ("250-..." continues,
// "250 ..." ends).
func readReply(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for i := 0; i < 64; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		b.WriteString(line)
		if len(line) < 4 || line[3] != '-' {
			return b.String(), nil
		}
	}
	return "", fmt.Errorf("reply too long")
}
