// An independently enrolled Linux client binds both DNS and HTTPS to its TUN.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

func verified(r *http.Response, ip string, now int64) bool {
	if r.StatusCode != 200 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 131073))
	var v struct {
		Version    int
		ClientIP   string
		ServerTime int64
	}
	return err == nil && len(raw) <= 131072 && json.Unmarshal(raw, &v) == nil && v.Version == 1 && v.ClientIP == ip && v.ServerTime >= now-10 && v.ServerTime <= now+5
}
func probe(iface, ip string) bool {
	dev, err := net.InterfaceByName(iface)
	if err != nil || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagPointToPoint == 0 {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var bind error
		err := c.Control(func(fd uintptr) {
			bind = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		})
		if err != nil {
			return err
		}
		return bind
	}}
	var queried atomic.Bool
	d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		queried.Store(true)
		return d.DialContext(ctx, network, "1.1.1.1:53")
	}}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", addr)
	}}
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://vpn.fortisnet.io/api/nodes", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Cache-Control", "no-cache, no-store")
	r, err := client.Do(req)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	return queried.Load() && verified(r, ip, time.Now().Unix())
}
func main() {
	start := time.Now().Unix()
	if len(os.Args) != 3 || !probe(os.Args[1], os.Args[2]) {
		os.Exit(1)
	}
	fmt.Println(start, os.Args[2])
}
