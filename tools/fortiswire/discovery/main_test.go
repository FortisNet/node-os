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
	if json.Unmarshal(heartbeat(priv, "lon", 1234), &v) != nil || v.ID != "lon" || v.Time != 1234 || !ed25519.Verify(pub, []byte("FortisWire node presence v1\nlon\n1234"), v.Signature) {
		t.Fatal("invalid signed heartbeat")
	}
}
