// Discovery-only agent. It never opens a listener or changes routes.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

const endpoint = "https://vpn.fortisnet.io/api/nodes/register"
const keyFile = "node.key"

func identity(create bool) ed25519.PrivateKey {
	if create {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			log.Fatal(err)
		}
		f, err := os.OpenFile(keyFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			log.Fatal(err)
		}
		if _, err = f.Write(seed); err != nil {
			log.Fatal(err)
		}
		if err = f.Close(); err != nil {
			log.Fatal(err)
		}
	}
	info, err := os.Lstat(keyFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		log.Fatal("private node identity required")
	}
	seed, err := os.ReadFile(keyFile)
	if err != nil || len(seed) != ed25519.SeedSize {
		log.Fatal("invalid node key")
	}
	return ed25519.NewKeyFromSeed(seed)
}
func heartbeat(key ed25519.PrivateKey, id string, now int64, cpu *int) []byte {
	msg := "FortisWire node presence v1\n" + id + "\n" + strconv.FormatInt(now, 10)
	data := map[string]any{"id": id, "time": now}
	if cpu != nil {
		data["cpuPercent"] = *cpu
		msg = "FortisWire node presence v2\n" + id + "\n" + strconv.FormatInt(now, 10) + "\n" + strconv.Itoa(*cpu)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(msg)))
	data["signature"] = sig
	raw, _ := json.Marshal(data)
	return raw
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: discovery init|public|NODE_ID")
	}
	id := os.Args[1]
	key := identity(id == "init")
	if id == "init" || id == "public" {
		fmt.Println(base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
		return
	}
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	previous := 0
	var last cpuTimes
	for {
		current := readCPU()
		now := time.Now()
		cpu := cpuPercent(last, current)
		var body []byte
		if path, ok := os.LookupEnv("FORTIS_GATEWAY_HEALTH"); ok {
			body = healthHeartbeat(key, id, now.Unix(), cpu, readHealth(path, now))
		} else {
			body = heartbeat(key, id, now.Unix(), cpu)
		}
		r, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
		last = current
		status := -1
		if err == nil {
			status = r.StatusCode
			r.Body.Close()
		}
		if previous != status {
			log.Printf("registration status %d", status)
			previous = status
		}
		time.Sleep(10 * time.Second)
	}
}
