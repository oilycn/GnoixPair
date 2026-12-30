package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"gnoixpair/internal/lockdown"
	"gnoixpair/internal/usbmux"
)

//go:embed static/index.html
var indexHTMLTemplate string

const (
	maxJobs        = 32
	jobRetention   = 30 * time.Minute
	maxRequestBody = 1 << 20
)

// Job represents an asynchronous pairing or export operation stored in memory only.
type Job struct {
	ID              string    `json:"id"`
	Status          string    `json:"status"` // "running" | "waiting_trust" | "verifying" | "done" | "error"
	Stage           string    `json:"stage"`
	Message         string    `json:"message"`
	FileName        string    `json:"fileName,omitempty"`
	DownloadURL     string    `json:"downloadUrl,omitempty"`
	VerifiedTLS     bool      `json:"verifiedTls"`
	VerifyDetail    string    `json:"verifyDetail,omitempty"`
	WifiSyncEnabled *bool     `json:"wifiSyncEnabled"`
	WifiSyncDetail  string    `json:"wifiSyncDetail,omitempty"`
	UDID            string    `json:"udid,omitempty"`
	DeviceName      string    `json:"deviceName,omitempty"`
	HostID          string    `json:"hostId,omitempty"`
	Source          string    `json:"source,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`

	plistXML []byte
}

// Server serves the local 127.0.0.1 pairing web UI and JSON API.
type Server struct {
	token     string
	mu        sync.Mutex
	jobs      map[string]*Job
	activeJob string
	mux       *http.ServeMux
	// listDevices is usbmux.ListDevices in production and replaceable in tests.
	listDevices func() ([]usbmux.Device, error)
}

func NewServer() (*Server, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}
	s := &Server{
		token:       hex.EncodeToString(tokenBytes),
		jobs:        make(map[string]*Job),
		mux:         http.NewServeMux(),
		listDevices: usbmux.ListDevices,
	}
	s.registerRoutes()
	return s, nil
}

func (s *Server) Token() string {
	return s.token
}

// isLoopbackHost reports whether a Host header value (host or host:port) names
// the local loopback interface. It exists to stop DNS rebinding: a browser
// talking to a rebound attacker domain would send that domain in Host.
func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isAllowedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return isLoopbackHost(u.Host)
}

// Handler returns the root HTTP handler guarded by Host/Origin checks for
// loopback-only access.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !isLoopbackHost(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅允许通过本机回环地址访问"})
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !isAllowedOrigin(origin) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "拒绝跨站请求"})
			return
		}
		if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "拒绝跨站请求"})
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

// Listen binds strictly to 127.0.0.1 on the preferred port, falling back to an ephemeral port if occupied.
func Listen(preferredPort int) (net.Listener, string, error) {
	if preferredPort > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", preferredPort)
		if ln, err := net.Listen("tcp", addr); err == nil {
			return ln, fmt.Sprintf("http://%s", ln.Addr().String()), nil
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	return ln, fmt.Sprintf("http://%s", ln.Addr().String()), nil
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/devices", s.withAuth(s.handleDevices))
	s.mux.HandleFunc("/api/pair", s.withAuth(s.handlePair))
	s.mux.HandleFunc("/api/read-existing", s.withAuth(s.handleReadExisting))
	s.mux.HandleFunc("/api/wifi-sync", s.withAuth(s.handleWifiSync))
	s.mux.HandleFunc("/api/jobs/", s.withAuth(s.handleJobStatus))
	s.mux.HandleFunc("/api/download/", s.withAuth(s.handleDownload))
}

// withAuth accepts the session token only via the X-Gnoix-Token header so the
// secret never appears in URLs, browser history or server logs.
func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		supplied := r.Header.Get("X-Gnoix-Token")
		if subtle.ConstantTimeCompare([]byte(supplied), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "无效的本地访问令牌"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	html := strings.ReplaceAll(indexHTMLTemplate, "__GNOIX_TOKEN__", s.token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write([]byte(html))
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	rawDevices, err := s.listDevices()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"devices": []lockdown.DeviceInfo{},
			"error":   err.Error(),
		})
		return
	}
	// Probe devices concurrently; each probe is bounded by its own 4s deadline.
	infos := make([]lockdown.DeviceInfo, len(rawDevices))
	var wg sync.WaitGroup
	for i, dev := range rawDevices {
		wg.Add(1)
		go func(idx int, d usbmux.Device) {
			defer wg.Done()
			infos[idx] = lockdown.ProbeDeviceInfo(d)
		}(i, dev)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": infos,
	})
}

type pairRequest struct {
	DeviceID int    `json:"deviceId"`
	UDID     string `json:"udid"`
}

func findDeviceByID(devices []usbmux.Device, deviceID int) *usbmux.Device {
	for i := range devices {
		if devices[i].DeviceID == deviceID {
			return &devices[i]
		}
	}
	return nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求 JSON 格式错误"})
		return false
	}
	return true
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	var req pairRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.DeviceID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少有效的 deviceId"})
		return
	}
	// Creating a fresh pairing is a USB-only operation (like idevicepair /
	// idevice_pair); network devices must reuse the pairing record the OS
	// already holds.
	devices, err := s.listDevices()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无法列出已连接设备：" + err.Error()})
		return
	}
	target := findDeviceByID(devices, req.DeviceID)
	if target == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "设备未连接或已断开，请重新插线并刷新设备列表"})
		return
	}
	if target.ConnectionType != "USB" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "新建配对需要通过 USB 数据线连接设备；Wi-Fi 连接的设备请使用「读取本机已有配对」"})
		return
	}

	job, err := s.startJob("connecting", "正在初始化独立 Classic Lockdown 配对...", "new_pair")
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	s.runJob(job.ID, func() (*lockdown.ExportResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return lockdown.PairAndExport(ctx, req.DeviceID, func(stage, msg string) {
			status := "running"
			switch stage {
			case "waiting_trust":
				status = "waiting_trust"
			case "verifying", "saving":
				status = "verifying"
			}
			s.updateJob(job.ID, func(j *Job) {
				j.Status = status
				j.Stage = stage
				j.Message = msg
			})
		})
	})

	writeJSON(w, http.StatusOK, map[string]any{"jobId": job.ID})
}

func (s *Server) handleReadExisting(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	var req pairRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.UDID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少有效的 udid"})
		return
	}

	job, err := s.startJob("reading", "正在读取系统已有配对记录并校验 TLS...", "system_record")
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	s.runJob(job.ID, func() (*lockdown.ExportResult, error) {
		return lockdown.ReadSystemPairRecord(req.UDID, req.DeviceID)
	})

	writeJSON(w, http.StatusOK, map[string]any{"jobId": job.ID})
}

func (s *Server) handleWifiSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	var req pairRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	udid := strings.TrimSpace(req.UDID)
	if req.DeviceID <= 0 || udid == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少有效的 deviceId 或 udid"})
		return
	}
	devices, err := s.listDevices()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无法列出已连接设备：" + err.Error()})
		return
	}
	target := findDeviceByID(devices, req.DeviceID)
	if target == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "设备未连接或已断开，请重新插线并刷新设备列表"})
		return
	}
	if target.ConnectionType != "USB" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "开启 Wi-Fi 同步需要通过 USB 数据线连接设备"})
		return
	}
	enabled, detail, err := lockdown.EnableWifiSync(req.DeviceID, udid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":              false,
			"wifiSyncEnabled": enabled,
			"detail":          detail,
			"error":           err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"wifiSyncEnabled": enabled,
		"detail":          detail,
	})
}

func (s *Server) handleJobStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/jobs/")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 jobId"})
		return
	}
	s.mu.Lock()
	job, ok := s.jobs[id]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "任务不存在"})
		return
	}
	snapshot := *job
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/download/")
	s.mu.Lock()
	job, ok := s.jobs[id]
	var data []byte
	var fileName string
	if ok && len(job.plistXML) > 0 {
		data = make([]byte, len(job.plistXML))
		copy(data, job.plistXML)
		fileName = job.FileName
	}
	s.mu.Unlock()

	if !ok || len(data) == 0 {
		http.NotFound(w, r)
		return
	}
	if fileName == "" {
		fileName = "gnoix.mobiledevicepairing"
	}
	w.Header().Set("Content-Type", "application/x-plist")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

// startJob registers a new background job unless another one is still running.
func (s *Server) startJob(stage, msg, source string) (*Job, error) {
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("生成任务 ID 失败：%w", err)
	}
	job := &Job{
		ID:        hex.EncodeToString(idBytes),
		Status:    "running",
		Stage:     stage,
		Message:   msg,
		Source:    source,
		CreatedAt: time.Now(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeJob != "" {
		return nil, errors.New("已有配对任务正在进行，请等待其完成后再试")
	}
	s.jobs[job.ID] = job
	s.activeJob = job.ID
	s.pruneOldJobsLocked()
	return job, nil
}

// runJob executes fn in a goroutine, converting panics and errors into a
// failed job instead of crashing the whole local server.
func (s *Server) runJob(id string, fn func() (*lockdown.ExportResult, error)) {
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				s.failJob(id, fmt.Sprintf("内部错误：%v", rec))
			}
		}()
		res, err := fn()
		if err != nil {
			s.failJob(id, err.Error())
			return
		}
		s.finishJobWithResult(id, res)
	}()
}

func (s *Server) updateJob(id string, fn func(j *Job)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if job, ok := s.jobs[id]; ok {
		fn(job)
	}
}

func (s *Server) failJob(id, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if job, ok := s.jobs[id]; ok {
		job.Status = "error"
		job.Stage = "failed"
		job.Message = message
	}
	if s.activeJob == id {
		s.activeJob = ""
	}
}

func (s *Server) finishJobWithResult(id string, res *lockdown.ExportResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		if s.activeJob == id {
			s.activeJob = ""
		}
		return
	}
	job.Status = "done"
	job.Stage = "completed"
	if res.VerifiedTLS {
		job.Message = "配对文件已生成，且 StartSession + 双向 TLS 校验通过，并已写入本机 usbmuxd！"
	} else {
		job.Message = "配对文件已生成并写入本机 usbmuxd（" + res.VerifyDetail + "）"
	}
	job.FileName = res.FileName
	job.DownloadURL = fmt.Sprintf("/api/download/%s", id)
	job.VerifiedTLS = res.VerifiedTLS
	job.VerifyDetail = res.VerifyDetail
	job.WifiSyncEnabled = res.WifiSyncEnabled
	job.WifiSyncDetail = res.WifiSyncDetail
	job.UDID = res.UDID
	job.DeviceName = res.DeviceName
	job.HostID = res.HostID
	job.Source = res.Source
	job.plistXML = res.PlistXML
	if s.activeJob == id {
		s.activeJob = ""
	}
}

// pruneOldJobsLocked removes finished jobs past the retention window, then
// enforces a hard cap so pairing records (and private keys) cannot accumulate
// in memory indefinitely.
func (s *Server) pruneOldJobsLocked() {
	cutoff := time.Now().Add(-jobRetention)
	for id, j := range s.jobs {
		if id == s.activeJob {
			continue
		}
		if j.Status == "done" || j.Status == "error" {
			if j.CreatedAt.Before(cutoff) {
				zeroJobSecrets(j)
				delete(s.jobs, id)
			}
		}
	}
	for len(s.jobs) > maxJobs {
		oldestID := ""
		var oldest time.Time
		for id, j := range s.jobs {
			if id == s.activeJob || j.Status == "running" || j.Status == "waiting_trust" || j.Status == "verifying" {
				continue
			}
			if oldestID == "" || j.CreatedAt.Before(oldest) {
				oldestID, oldest = id, j.CreatedAt
			}
		}
		if oldestID == "" {
			break
		}
		zeroJobSecrets(s.jobs[oldestID])
		delete(s.jobs, oldestID)
	}
}

func zeroJobSecrets(j *Job) {
	for i := range j.plistXML {
		j.plistXML[i] = 0
	}
	j.plistXML = nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
