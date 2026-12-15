package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

func TestWireFormat(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var v struct {
		ID        string
		Time      int64
		Signature []byte
	}
	if json.Unmarshal(heartbeat(priv, "lon", 1234, nil), &v) != nil || v.ID != "lon" || v.Time != 1234 || !ed25519.Verify(pub, []byte("FortisWire node presence v1\nlon\n1234"), v.Signature) {
		t.Fatal("invalid signed heartbeat")
	}
}

func TestLoad(t *testing.T) {
	a := parseCPU("cpu 10 0 0 80 10 0 0 0 7 0")
	b := parseCPU("cpu 30 0 0 150 15 0 0 5 9 0")
	load := cpuPercent(a, b)
	if load == nil || *load != 25 || cpuPercent(b, a) != nil || cpuPercent(a, a) != nil || cpuPercent(parseCPU("cpu bad"), b) != nil {
		t.Fatal("CPU sampling")
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var v struct {
		CPU       int `json:"cpuPercent"`
		Signature []byte
	}
	if json.Unmarshal(heartbeat(key, "lon", 1234, load), &v) != nil || v.CPU != 25 || !ed25519.Verify(pub, []byte("FortisWire node presence v2\nlon\n1234\n25"), v.Signature) {
		t.Fatal("CPU not signed")
	}
}
