package netstack

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

const maxStudioDNSQuery = 4096

// StartStudioDNS gives a single Microsandbox job a loopback-only DNS upstream.
// Use the same hostname and address checks as the packet router, then leave
// connection authorization and DNS rebinding enforcement to msb as well.
func StartStudioDNS(ctx context.Context, guard netguard.Policy, servers []string, log *slog.Logger) (string, func(), error) {
	return startStudioDNS(ctx, Policy{NetGuard: guard, DNSServers: servers}, log)
}

func startStudioDNS(ctx context.Context, policy Policy, log *slog.Logger) (string, func(), error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	addr := tcp.Addr().String()
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		tcp.Close()
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	// No DNS lease is shared across requests. The VM firewall maintains
	// its own leases. Bound both concurrency and wire message sizes.
	resolve := func(q []byte) []byte {
		r := Router{policy: policy, log: log}
		return r.handleDNS(ctx, q)
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	wg.Go(func() {
		// Receive the whole datagram even on Windows, where a short
		// buffer returns WSAEMSGSIZE and would stop the listener.
		var buf [65535]byte
		for {
			n, peer, err := udp.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if n < 12 || n > maxStudioDNSQuery || !peer.(*net.UDPAddr).IP.IsLoopback() {
				continue
			}
			select {
			case slots <- struct{}{}:
				query := append([]byte(nil), buf[:n]...)
				wg.Go(func() {
					defer func() { <-slots }()
					if reply := resolve(query); len(reply) > 0 {
						_, _ = udp.WriteTo(reply, peer)
					}
				})
			default:
			}
		}
	})
	wg.Go(func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() {
					defer func() { <-slots }()
					serveStudioDNSTCP(ctx, conn, resolve)
				})
			default:
				conn.Close()
			}
		}
	})
	closeListeners := sync.OnceFunc(func() { udp.Close(); tcp.Close() })
	stop := context.AfterFunc(ctx, closeListeners)
	return addr, func() {
		stop()
		cancel()
		closeListeners()
		wg.Wait()
	}, nil
}

func serveStudioDNSTCP(ctx context.Context, conn net.Conn, resolve func([]byte) []byte) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var buf [2 + maxStudioDNSQuery]byte
	for {
		_ = conn.SetDeadline(time.Now().Add(defaultDNSTimeout))
		if _, err := io.ReadFull(conn, buf[:2]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(buf[:2]))
		if n < 12 || n > maxStudioDNSQuery {
			return
		}
		if _, err := io.ReadFull(conn, buf[2:2+n]); err != nil {
			return
		}
		resp := resolve(buf[2 : 2+n])
		if len(resp) == 0 || len(resp) > 65535 {
			return
		}
		binary.BigEndian.PutUint16(buf[:2], uint16(len(resp)))
		if _, err := conn.Write(append(buf[:2], resp...)); err != nil {
			return
		}
	}
}
