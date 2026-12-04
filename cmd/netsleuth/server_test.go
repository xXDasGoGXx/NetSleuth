package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xXDasGoGXx/NetSleuth/internal/config"
	"github.com/xXDasGoGXx/NetSleuth/internal/fake"
	"github.com/xXDasGoGXx/NetSleuth/internal/inventory"
	"github.com/xXDasGoGXx/NetSleuth/internal/store"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte(`{"name":"lab","seeds":["192.168.99.1"],"discover_ranges":["10.0.8.0/24"],"dns_server":"off",
		"credentials":[{"name":"core","version":"2c","community_env":"C"}],"labels":{"3c:7c:3f:00:00:02":"Matt's PC"}}`), 0o600)
	cfg, err := config.Load(p, func(string) string { return "x" })
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = dir
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := newEngine(cfg, st, fake.HomeLab(), inventory.LoadOUI())
	if _, err := e.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func get(t *testing.T, h http.Handler, path string) (int, string, http.Header) {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
	b, _ := io.ReadAll(rr.Body)
	return rr.Code, string(b), rr.Header()
}

func TestAPI(t *testing.T) {
	e := testEngine(t)
	h := e.Handler()

	code, body, hdr := get(t, h, "/api/summary")
	var s summary
	if code != 200 || json.Unmarshal([]byte(body), &s) != nil || s.DevicesUp != 2 || s.NodesNow != 6 || len(s.DeviceList) != 2 {
		t.Fatalf("summary %d %s", code, body)
	}
	if !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'self'") || hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", hdr)
	}

	code, body, _ = get(t, h, "/api/nodes?q=3c7c.3f00.0002")
	if code != 200 || !strings.Contains(body, `"name":"Matt's PC"`) || !strings.Contains(body, `"total":1`) {
		t.Errorf("find by Cisco-style MAC: %s", body)
	}
	_, body, _ = get(t, h, "/api/nodes?q=core+te4/0/47")
	if !strings.Contains(body, `"total":3`) {
		t.Errorf("find by port: %s", body)
	}
	code, body, _ = get(t, h, "/api/node?mac=a8:a1:59:00:00:03")
	if code != 200 || !strings.Contains(body, `"Te4/0/39"`) || !strings.Contains(body, `"current":true`) {
		t.Errorf("node: %d %s", code, body)
	}
	code, body, _ = get(t, h, "/api/device?id=core")
	if code != 200 || !strings.Contains(body, `"node_count":3`) || !strings.Contains(body, `"neighbor":"ap-living eth0"`) {
		t.Errorf("device: %d %s", code, body)
	}
	if code, _, _ = get(t, h, "/api/device?id=nope"); code != 404 {
		t.Errorf("missing device: %d", code)
	}
	_, body, _ = get(t, h, "/api/map")
	if !strings.Contains(body, `"rtr.home.lan"`) || !strings.Contains(body, `group:core:Te4/0/47`) {
		t.Errorf("map: %s", body)
	}
	_, body, _ = get(t, h, "/api/reports")
	if !strings.Contains(body, `"shared_ports":[{`) {
		t.Errorf("reports: %s", body)
	}
	_, body, hdr = get(t, h, "/api/export/nodes.csv")
	if !strings.HasPrefix(body, "mac,ip,name") || !strings.Contains(hdr.Get("Content-Disposition"), "attachment") || strings.Count(body, "\n") != 7 {
		t.Errorf("csv: %s", body)
	}
	code, body, _ = get(t, h, "/")
	if code != 200 || !strings.Contains(body, "app.js") {
		t.Errorf("index: %d", code)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/api/summary", nil))
	if rr.Code != 405 {
		t.Errorf("POST allowed: %d", rr.Code)
	}
}

func TestCSVSafe(t *testing.T) {
	if csvSafe("=cmd()") != "'=cmd()" || csvSafe("ok") != "ok" {
		t.Error("csv injection")
	}
	if normMAC("3C-7C-3F-00-00-02") != "3c:7c:3f:00:00:02" || normMAC("zz") != "" {
		t.Error("normMAC")
	}
}
