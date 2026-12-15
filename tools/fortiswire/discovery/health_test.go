package main

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestReadiness(t *testing.T) {
	const ok = `{"checkedAt":100,"gateway":true,"forwarding":true,"dns":true,"exit":true,"availableSlots":0}`
	if parseHealth([]byte(ok), 119) != (health{100, true, 0}) {
		t.Fatal("reserved users must retain access")
	}
	for _, now := range []int64{99, 120} {
		if parseHealth([]byte(ok), now).Ready {
			t.Fatal("stale or future result")
		}
	}
	for _, bad := range []string{`{}`, `{"checkedAt":100,"gateway":true,"forwarding":true,"dns":true,"availableSlots":4}`, `{"checkedAt":100,"gateway":true,"forwarding":true,"dns":true,"exit":true,"availableSlots":33}`} {
		if parseHealth([]byte(bad), 100).Ready {
			t.Fatal("bad receipt")
		}
	}
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	var signed struct{ Signature []byte }
	if json.Unmarshal(healthHeartbeat(key, "lon", 100, nil, health{100, true, 0}), &signed) != nil ||
		!ed25519.Verify(key.Public().(ed25519.PublicKey), []byte("FortisWire node presence v3\nlon\n100\n-1\n100\ntrue\n0"), signed.Signature) {
		t.Fatal("wrong signature")
	}
}
