package notify

import (
	"crypto/tls"
	"net"
	"time"
)

func tlsDial(host, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	return tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: host})
}
