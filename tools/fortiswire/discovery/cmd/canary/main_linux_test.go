package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestEvidence(t *testing.T) {
	const body = `{"version":1,"serverTime":100,"clientIp":"192.0.2.1"}`
	for _, c := range []struct {
		ip   string
		now  int64
		code int
		ok   bool
	}{
		{"192.0.2.1", 100, 200, true}, {"192.0.2.1", 111, 200, false}, {"192.0.2.2", 100, 200, false}, {"192.0.2.1", 100, 302, false}} {
		r := &http.Response{Body: io.NopCloser(strings.NewReader(body)), StatusCode: c.code}
		if verified(r, c.ip, c.now) != c.ok {
			t.Fatal("incorrect evidence")
		}
	}
	if probe("lo", "192.0.2.1") {
		t.Fatal("loopback allowed")
	}
}
