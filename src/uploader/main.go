package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var site = "https://amxprof.hmm.su"

func validHex(s string, size int) bool {
	if len(s) != size || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func publish(url, token string, data []byte) (string, int) {
	client := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Second << (attempt - 1))
		}
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
		if err != nil {
			return "", 15
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 33))
		res.Body.Close()
		switch res.StatusCode {
		case 200, 201:
			if err == nil && validHex(string(body), 32) {
				return string(body), 0
			}
		case 401, 403:
			return "", 13
		default:
			if res.StatusCode >= 300 && res.StatusCode < 500 && res.StatusCode != 429 {
				return "", 14
			}
		}
	}
	return "", 15
}

func receipt(path, id string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".receipt-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(id)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path+".link")
}

func run() int {
	if len(os.Args) != 2 {
		return 11
	}
	path := os.Args[1]
	exe, err := os.Executable()
	if err != nil {
		return 12
	}
	key, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "upload.key"))
	token := strings.TrimSpace(string(key))
	if err != nil || !validHex(token, 64) {
		return 12
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 11
	}
	data, err := summarize(raw)
	if err != nil {
		return 11
	}
	id, code := publish(site+"/api/reports", token, data)
	if code != 0 {
		return code
	}
	if receipt(path, id) != nil {
		return 16
	}
	return 0
}

func main() { os.Exit(run()) }
