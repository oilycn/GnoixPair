package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gnoixpair/internal/usbmux"
)

func TestFindDeviceByID(t *testing.T) {
	devices := []usbmux.Device{
		{DeviceID: 1, UDID: "a", ConnectionType: "USB"},
		{DeviceID: 2, UDID: "b", ConnectionType: "Network"},
	}
	if got := findDeviceByID(devices, 2); got == nil || got.UDID != "b" {
		t.Fatalf("findDeviceByID(2) = %#v", got)
	}
	if got := findDeviceByID(devices, 3); got != nil {
		t.Fatalf("findDeviceByID(3) = %#v, want nil", got)
	}
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s
}

func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:18492":              true,
		"localhost:18492":              true,
		"LOCALHOST":                    true,
		"[::1]:18492":                  true,
		"127.0.0.1":                    true,
		"evil.example:18492":           false,
		"localhost.evil.example:18492": false,
		"127.0.0.1.evil.example":       false,
		"":                             false,
	}
	for host, want := range cases {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestHandlerRejectsRebindingHost(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()

	// DNS rebinding: attacker-controlled Host header must not receive the page
	// (which embeds the API token).
	req := httptest.NewRequest(http.MethodGet, "http://evil.example:18492/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("rebound Host status = %d, want 403", rec.Code)
	}
	if strings.Contains(rec.Body.String(), s.Token()) {
		t.Fatal("response leaked the API token to a non-loopback Host")
	}

	// Same check on the API even with a valid token.
	req = httptest.NewRequest(http.MethodGet, "http://evil.example:18492/api/jobs/abc", nil)
	req.Header.Set("X-Gnoix-Token", s.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("API with rebound Host status = %d, want 403", rec.Code)
	}

	for _, host := range []string{"127.0.0.1:18492", "localhost:18492", "[::1]:18492"} {
		req = httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), s.Token()) {
			t.Fatalf("loopback Host %q: status=%d", host, rec.Code)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("loopback Host %q: missing Content-Security-Policy", host)
		}
	}
}

func TestHandlerRejectsCrossSiteRequests(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/jobs/abc", nil)
	req.Header.Set("X-Gnoix-Token", s.Token())
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin request status = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18492/api/pair", strings.NewReader(`{"deviceId":1}`))
	req.Header.Set("X-Gnoix-Token", s.Token())
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST status = %d, want 403", rec.Code)
	}

	// Same-origin API calls from the UI must pass the guard.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/jobs/nope", nil)
	req.Header.Set("X-Gnoix-Token", s.Token())
	req.Header.Set("Origin", "http://127.0.0.1:18492")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("same-origin request status = %d, want 404 (auth passed)", rec.Code)
	}
}

func TestAPIRequiresHeaderToken(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()

	check := func(desc string, req *http.Request, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s: status = %d, want %d (body: %s)", desc, rec.Code, want, rec.Body.String())
		}
	}

	check("no token", httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/jobs/nope", nil), http.StatusForbidden)

	// Query-string tokens are no longer accepted.
	check("query token", httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/jobs/nope?token="+s.Token(), nil), http.StatusForbidden)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/jobs/nope", nil)
	req.Header.Set("X-Gnoix-Token", "wrong-token")
	check("wrong header token", req, http.StatusForbidden)

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/jobs/nope", nil)
	req.Header.Set("X-Gnoix-Token", s.Token())
	check("valid header token", req, http.StatusNotFound)
}

func TestDownloadRequiresHeaderToken(t *testing.T) {
	s := newTestServer(t)
	s.jobs["job1"] = &Job{
		ID:       "job1",
		Status:   "done",
		FileName: "device.mobiledevicepairing",
		plistXML: []byte("<plist/>"),
	}
	h := s.Handler()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/download/job1?token="+s.Token(), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("query-token download status = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18492/api/download/job1", nil)
	req.Header.Set("X-Gnoix-Token", s.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("header-token download status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != "<plist/>" {
		t.Fatalf("download body = %q", got)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="device.mobiledevicepairing"`) {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
}

func TestPairRejectsNonUSBDevice(t *testing.T) {
	s := newTestServer(t)
	s.listDevices = func() ([]usbmux.Device, error) {
		return []usbmux.Device{{DeviceID: 5, UDID: "wifi-udid", ConnectionType: "Network"}}, nil
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18492/api/pair", strings.NewReader(`{"deviceId":5,"udid":"wifi-udid"}`))
	req.Header.Set("X-Gnoix-Token", s.Token())
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("network device /api/pair status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "USB") {
		t.Fatalf("expected a USB hint in the error, got: %s", rec.Body.String())
	}
}

func TestSecondJobRejectedWhileOneActive(t *testing.T) {
	s := newTestServer(t)
	s.listDevices = func() ([]usbmux.Device, error) {
		return []usbmux.Device{{DeviceID: 1, UDID: "usb-udid", ConnectionType: "USB"}}, nil
	}
	first, err := s.startJob("connecting", "busy", "new_pair")
	if err != nil {
		t.Fatalf("startJob: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18492/api/pair", strings.NewReader(`{"deviceId":1,"udid":"x"}`))
	req.Header.Set("X-Gnoix-Token", s.Token())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("concurrent /api/pair status = %d, want 409", rec.Code)
	}

	s.failJob(first.ID, "boom")
	second, err := s.startJob("connecting", "again", "new_pair")
	if err != nil {
		t.Fatalf("startJob after failure: %v", err)
	}
	if second.ID == first.ID {
		t.Fatal("expected a fresh job id")
	}
}

func TestPruneOldJobsZeroesSecretsAndCapsSize(t *testing.T) {
	s := newTestServer(t)
	old := &Job{ID: "old", Status: "done", CreatedAt: time.Now().Add(-time.Hour), plistXML: []byte("private-key-material")}
	s.jobs["old"] = old
	for i := 0; i < maxJobs+5; i++ {
		id := fmt.Sprintf("j%02d", i)
		s.jobs[id] = &Job{ID: id, Status: "done", CreatedAt: time.Now().Add(time.Duration(i) * time.Second), plistXML: []byte("secret")}
	}

	s.pruneOldJobsLocked()

	if _, ok := s.jobs["old"]; ok {
		t.Fatal("expired job was not pruned")
	}
	if len(old.plistXML) != 0 {
		t.Fatal("pruned job secrets were not cleared")
	}
	if len(s.jobs) > maxJobs {
		t.Fatalf("job count = %d, want <= %d", len(s.jobs), maxJobs)
	}
	if _, ok := s.jobs["j00"]; ok {
		t.Fatal("oldest finished job should be evicted first")
	}
}

func TestWifiSyncRequiresAuthAndUSBDevice(t *testing.T) {
	s := newTestServer(t)
	s.listDevices = func() ([]usbmux.Device, error) {
		return []usbmux.Device{{DeviceID: 5, UDID: "wifi-udid", ConnectionType: "Network"}}, nil
	}

	// Missing token -> 403
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18492/api/wifi-sync", strings.NewReader(`{"deviceId":5,"udid":"wifi-udid"}`))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated /api/wifi-sync status = %d, want 403", rec.Code)
	}

	// Network device -> 400
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18492/api/wifi-sync", strings.NewReader(`{"deviceId":5,"udid":"wifi-udid"}`))
	req.Header.Set("X-Gnoix-Token", s.Token())
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("network device /api/wifi-sync status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "USB") {
		t.Fatalf("expected USB hint in error, got: %s", rec.Body.String())
	}
}
