package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"
)

// A gateway opts into v3. Only an independent, recent end-to-end canary
// and an issuer capacity reading may assert readiness. No client data.
type health struct {
	CheckedAt int64 `json:"checkedAt"`
	Ready     bool  `json:"ready"`
	Available int   `json:"availableSlots"`
}

func readHealth(path string, now time.Time) health {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return health{}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != 0 || info.Size() > 512 {
		return health{}
	}
	var raw [513]byte
	n, err := file.Read(raw[:])
	if err != nil || int64(n) != info.Size() {
		return health{}
	}
	return parseHealth(raw[:n], now.Unix())
}

func parseHealth(raw []byte, now int64) health {
	var v struct {
		CheckedAt                      int64
		Gateway, Forwarding, DNS, Exit bool
		AvailableSlots                 *int
	}
	if json.Unmarshal(raw, &v) != nil || v.CheckedAt > now || v.CheckedAt <= now-20 ||
		!v.Gateway || !v.Forwarding || !v.DNS || !v.Exit ||
		v.AvailableSlots == nil || *v.AvailableSlots < 0 || *v.AvailableSlots > 32 {
		return health{}
	}
	return health{v.CheckedAt, true, *v.AvailableSlots}
}

func healthHeartbeat(key ed25519.PrivateKey, id string, now int64, cpu *int, h health) []byte {
	load := -1
	if cpu != nil {
		load = *cpu
	}
	payload := fmt.Sprintf("FortisWire node presence v3\n%s\n%d\n%d\n%d\n%t\n%d", id, now, load, h.CheckedAt, h.Ready, h.Available)
	body, _ := json.Marshal(map[string]any{"id": id, "time": now, "cpuPercent": cpu, "health": h, "signature": ed25519.Sign(key, []byte(payload))})
	return body
}
