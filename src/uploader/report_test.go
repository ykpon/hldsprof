package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSummary(t *testing.T) {
	input := []byte(`{"schema":1,"pid":42,"map":"de_dust2","duration_ms":4,"main_thread_cpu_ms":2,
 "sampling":{"overwritten":0},"maps":[{"begin":50,"end":300,"offset":0,"path":"/private/game.so"}],
 "jit":[{"begin":100,"end":200,"plugin":"example.amxx"}],
 "samples":[[1.1,100],[1.8,150],[2.1,199],[2.2,200]],
 "frames":{"slowest":[{"start_ms":1.8,"end_ms":2.2,"wall_ms":0.4,"thread_cpu_ms":0.3,"top_plugin":"example.amxx"}]},
 "scopes":[{"calls":2,"total_wall_ms":3}],
 "plugin_usage":[{"cpu_ns":895,"resident_bytes":20480,"functions":[{"name":"on_frame"}]}]}`)
	data, err := summarize(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"pid"`, `"maps"`, `"jit"`, `"scopes"`, "/private/"} {
		if bytes.Contains(data, []byte(field)) {
			t.Fatal(field)
		}
	}
	var got struct {
		CPU struct {
			Components []row
			Bins       []int `json:"samples_by_time"`
		}
		Frames struct {
			Slowest []struct {
				CPU struct{ Components []row }
				Top string `json:"top_plugin"`
			}
		}
		Plugins []row `json:"plugin_usage"`
		Scopes  []row `json:"scope_timing"`
	}
	if err = json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	top := got.CPU.Components[0]
	if top["component"] != "example.amxx" || top["estimated_cpu_ms"] != 1.5 || len(got.CPU.Bins) != 60 {
		t.Fatal(top)
	}
	gap := got.Frames.Slowest[0]
	if gap.Top != "example.amxx" || gap.CPU.Components[0]["samples"] != float64(2) {
		t.Fatal(gap)
	}
	if got.Plugins[0]["cpu_ns"] != float64(895) || got.Scopes[0]["avg_wall_ms"] != 1.5 {
		t.Fatal("timings")
	}
	tail, err := summarize(bytes.Replace(input, []byte(`"overwritten":0`), []byte(`"overwritten":1`), 1))
	if err != nil || bytes.Contains(tail, []byte("estimated_cpu_ms")) || bytes.Contains(tail, []byte("samples_by_time")) {
		t.Fatal("overwritten samples")
	}
}

func TestEmpty(t *testing.T) {
	data, err := summarize([]byte(`{"schema":1,"samples":[],"frames":{"slowest":[]},"scopes":[],"plugin_usage":[{"cpu_ns":55}]}`))
	if err != nil || !bytes.Contains(data, []byte(`"functions":[]`)) || !bytes.Contains(data, []byte(`"cpu_ns":55`)) {
		t.Fatal(string(data), err)
	}
}

func TestOffset(t *testing.T) {
	maps := []mapping{{Begin: 4096, End: 8192, Offset: 2048, Path: "game.so"}}
	syms := map[string][]symbol{"game.so": {{2050, 2060, "test"}}}
	if resolve(4098, nil, maps, syms).function != "test" || resolve(4108, nil, maps, syms).function != "" {
		t.Fatal("symbol range")
	}
}

func TestDuplicateLibraryNames(t *testing.T) {
	maps := []mapping{{Begin: 10, End: 20, Path: "/x/a.so", Label: "a.so"}, {Begin: 20, End: 30, Path: "/y/a.so", Label: "a.so #2"}}
	if resolve(12, nil, maps, nil).component != "a.so" || resolve(25, nil, maps, nil).component != "a.so #2" {
		t.Fatal("library aliases merged")
	}
}

func TestPublish(t *testing.T) {
	id := strings.Repeat("b", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "" || r.URL.Path == "/private" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", 307)
			return
		}
		w.WriteHeader(201)
		w.Write([]byte(id))
	}))
	defer server.Close()
	if _, code := publish(server.URL+"/private", nil); code != 13 {
		t.Fatal(code)
	}
	if _, code := publish(server.URL+"/redirect", nil); code != 14 {
		t.Fatal(code)
	}
	got, code := publish(server.URL, []byte("{}"))
	if code != 0 || got != id {
		t.Fatal(code)
	}
	path := filepath.Join(t.TempDir(), "hp.json")
	if err := receipt(path, got); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path + ".link")
	if err != nil || string(data) != id {
		t.Fatal("receipt")
	}
}
