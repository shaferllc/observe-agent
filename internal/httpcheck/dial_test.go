package httpcheck

import (
	"context"
	"net"
	"time"
)

type netDialer struct{}

func (netDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
}
