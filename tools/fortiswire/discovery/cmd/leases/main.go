// London qualification only. Receive the signed per-host lease snapshot over
// HTTPS and acknowledge only after the gateway has durably accepted it.
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
	"time"
)

const endpoint = "https://account.fortisnet.io/internal/grants"

func poll(client *http.Client, applied string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, nil)
	if err != nil {
		return applied, err
	}
	if applied != "" {
		req.Header.Set("X-Applied", applied)
	}
	res, err := client.Do(req)
	if err != nil {
		return applied, err
	}
	defer res.Body.Close()
	if res.StatusCode == 204 {
		return applied, nil
	}
	if res.StatusCode != 200 {
		return applied, fmt.Errorf("publisher HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(data) > 4096 || len(data) < 130 {
		return applied, fmt.Errorf("invalid response length")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if digest == applied {
		return applied, nil
	}
	cmd := exec.Command("/usr/sbin/chroot", "/opt/fw-london", "/fortiswired", "--leases")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil || string(out) != "ok leases\n" {
		return applied, fmt.Errorf("gateway refused update")
	}
	return digest, nil
}
func main() {
	client := &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var applied string
	for {
		digest, err := poll(client, applied)
		if err != nil {
			log.Println(err)
			time.Sleep(2 * time.Second)
			continue
		}
		applied = digest
	}
}
