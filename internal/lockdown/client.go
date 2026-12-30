package lockdown

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"gnoixpair/internal/plist"
	"gnoixpair/internal/usbmux"
)

const (
	LockdownPort           = 62078
	clientLabel            = "GnoixPair"
	wirelessLockdownDomain = "com.apple.mobile.wireless_lockdown"
	enableWifiSyncKey      = "EnableWifiConnections"

	// probeTimeout bounds the whole metadata probe of a single device, similar
	// to idevice_pair's DESCRIBE_TIMEOUT (4s).
	probeTimeout = 4 * time.Second

	defaultTrustWait  = 90 * time.Second
	defaultRetryDelay = 1500 * time.Millisecond
	verifyTimeout     = 20 * time.Second
)

// DeviceInfo holds basic metadata probed from lockdownd over USB.
type DeviceInfo struct {
	DeviceID         int    `json:"deviceId"`
	UDID             string `json:"udid"`
	Name             string `json:"name"`
	ProductType      string `json:"productType"`
	ProductVersion   string `json:"productVersion"`
	HasSystemPairing bool   `json:"hasSystemPairing"`
	WifiSyncEnabled  *bool  `json:"wifiSyncEnabled"`
	WifiSyncDetail   string `json:"wifiSyncDetail,omitempty"`
	ConnectionType   string `json:"connectionType"`
	ProbeError       string `json:"probeError,omitempty"`
}

// ExportResult contains the exported Classic Lockdown pairing file and verification summary.
type ExportResult struct {
	UDID            string
	DeviceName      string
	ProductType     string
	ProductVersion  string
	HostID          string
	SystemBUID      string
	FileName        string
	PlistXML        []byte
	VerifiedTLS     bool
	VerifyDetail    string
	WifiSyncEnabled *bool
	WifiSyncDetail  string
	HasEscrowBag    bool
	Source          string // "new_pair" | "system_record"
}

type verifyOutcome struct {
	verified        bool
	detail          string
	wifiSyncEnabled *bool
	wifiSyncDetail  string
}

// Client speaks Apple's lockdownd plist protocol (4-byte BE length + XML plist).
type Client struct {
	conn net.Conn
	// deadline, when non-zero, caps the total time spent in requests on this
	// client. It is used for short-lived device probing.
	deadline time.Time
}

func DialUSB(deviceID int) (*Client, error) {
	conn, err := usbmux.Connect(deviceID, LockdownPort)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

func (c *Client) Close() {
	if c != nil && c.conn != nil {
		_ = c.conn.Close()
	}
}

// effectiveTimeout limits d to the remaining overall client deadline, if any.
func (c *Client) effectiveTimeout(d time.Duration) time.Duration {
	if c.deadline.IsZero() {
		return d
	}
	remaining := time.Until(c.deadline)
	if remaining <= 0 {
		return time.Millisecond
	}
	if remaining < d {
		return remaining
	}
	return d
}

func (c *Client) SendPlist(msg map[string]any) error {
	if _, ok := msg["Label"]; !ok {
		msg["Label"] = clientLabel
	}
	body, err := plist.EncodeXML(msg)
	if err != nil {
		return err
	}
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(body)))

	_ = c.conn.SetWriteDeadline(time.Now().Add(c.effectiveTimeout(10 * time.Second)))
	if _, err := c.conn.Write(header); err != nil {
		return fmt.Errorf("lockdownd 写入长度头失败：%w", err)
	}
	if _, err := c.conn.Write(body); err != nil {
		return fmt.Errorf("lockdownd 写入 plist 失败：%w", err)
	}
	return nil
}

func (c *Client) RecvPlist(timeout time.Duration) (map[string]any, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(c.effectiveTimeout(timeout)))
	header := make([]byte, 4)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return nil, fmt.Errorf("lockdownd 读取长度头失败：%w", err)
	}
	length := binary.BigEndian.Uint32(header)
	if length == 0 || length > 10*1024*1024 {
		return nil, fmt.Errorf("lockdownd 响应长度异常：%d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(c.conn, body); err != nil {
		return nil, fmt.Errorf("lockdownd 读取 plist 失败：%w", err)
	}
	val, err := plist.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("lockdownd 解析响应失败：%w", err)
	}
	dict, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("lockdownd 响应不是字典")
	}
	return dict, nil
}

func (c *Client) Request(msg map[string]any, timeout time.Duration) (map[string]any, error) {
	if err := c.SendPlist(msg); err != nil {
		return nil, err
	}
	return c.RecvPlist(timeout)
}

func (c *Client) QueryType() (string, error) {
	resp, err := c.Request(map[string]any{"Request": "QueryType"}, 8*time.Second)
	if err != nil {
		return "", err
	}
	if errStr := asString(resp["Error"]); errStr != "" {
		return "", fmt.Errorf("QueryType 错误：%s", errStr)
	}
	t := asString(resp["Type"])
	if t == "" {
		return "", errors.New("QueryType 未返回 Type")
	}
	return t, nil
}

func (c *Client) GetValue(domain, key string) (any, error) {
	req := map[string]any{"Request": "GetValue"}
	if domain != "" {
		req["Domain"] = domain
	}
	if key != "" {
		req["Key"] = key
	}
	resp, err := c.Request(req, 8*time.Second)
	if err != nil {
		return nil, err
	}
	if errStr := asString(resp["Error"]); errStr != "" {
		return nil, fmt.Errorf("GetValue(%s) 错误：%s", key, errStr)
	}
	return resp["Value"], nil
}

func (c *Client) SetValue(domain, key string, value any) error {
	req := map[string]any{
		"Request": "SetValue",
		"Value":   value,
	}
	if domain != "" {
		req["Domain"] = domain
	}
	if key != "" {
		req["Key"] = key
	}
	resp, err := c.Request(req, 8*time.Second)
	if err != nil {
		return err
	}
	if errStr := asString(resp["Error"]); errStr != "" {
		return fmt.Errorf("SetValue(%s) 错误：%s", key, errStr)
	}
	return nil
}

// GetWifiSyncEnabled queries com.apple.mobile.wireless_lockdown / EnableWifiConnections.
// MissingValue means Wi-Fi sync has never been enabled on this device.
func (c *Client) GetWifiSyncEnabled() (bool, error) {
	req := map[string]any{
		"Request": "GetValue",
		"Domain":  wirelessLockdownDomain,
		"Key":     enableWifiSyncKey,
	}
	resp, err := c.Request(req, 8*time.Second)
	if err != nil {
		return false, err
	}
	if errStr := asString(resp["Error"]); errStr != "" {
		if strings.Contains(errStr, "MissingValue") {
			return false, nil
		}
		return false, fmt.Errorf("GetValue(%s) 错误：%s", enableWifiSyncKey, errStr)
	}
	switch v := resp["Value"].(type) {
	case bool:
		return v, nil
	case int64:
		return v != 0, nil
	case uint64:
		return v != 0, nil
	case int:
		return v != 0, nil
	default:
		return false, nil
	}
}

// SetWifiSyncEnabled writes EnableWifiConnections and reads it back to confirm.
func (c *Client) SetWifiSyncEnabled(enabled bool) error {
	if err := c.SetValue(wirelessLockdownDomain, enableWifiSyncKey, enabled); err != nil {
		return err
	}
	got, err := c.GetWifiSyncEnabled()
	if err != nil {
		return err
	}
	if got != enabled {
		return fmt.Errorf("写入 Wi-Fi 同步开关后复核仍为 %v", got)
	}
	return nil
}

func checkOrEnableWifiSync(c *Client, autoEnable bool) (*bool, string) {
	enabled, err := c.GetWifiSyncEnabled()
	if err != nil {
		if !autoEnable {
			return nil, fmt.Sprintf("Wi-Fi 同步：探测失败（%v）", err)
		}
		f := false
		return &f, fmt.Sprintf("Wi-Fi 同步：未自动开启（%v）", err)
	}
	if enabled {
		t := true
		return &t, "Wi-Fi 同步：已开启（免 VPN 62078 就绪）"
	}
	if !autoEnable {
		f := false
		return &f, "Wi-Fi 同步：未开启"
	}
	if err := c.SetWifiSyncEnabled(true); err != nil {
		f := false
		return &f, fmt.Sprintf("Wi-Fi 同步：未自动开启（%v）", err)
	}
	t := true
	return &t, "Wi-Fi 同步：已自动开启（免 VPN 62078 就绪）"
}

// UpgradeTLS upgrades the lockdownd connection to mutually authenticated TLS.
// The device certificate chain is verified against rootCertPEM, the Root CA
// stored in the pairing record. Hostname verification is not applicable here
// because the device certificate is issued by that local Root CA and carries
// no SAN.
func (c *Client) UpgradeTLS(hostCertPEM, hostKeyPEM, rootCertPEM []byte) error {
	pair, err := tls.X509KeyPair(hostCertPEM, hostKeyPEM)
	if err != nil {
		return fmt.Errorf("加载 Host 证书/私钥失败：%w", err)
	}
	if len(parseCertificates(rootCertPEM)) == 0 {
		return errors.New("配对记录中的 RootCertificate 无效，无法校验设备证书")
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Normal verification is replaced by VerifyPeerCertificate below so the
		// chain is checked against the pairing record's Root CA without
		// requiring a server name.
		InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &pair, nil
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyDeviceCertificateChain(rawCerts, rootCertPEM)
		},
	}
	tlsConn := tls.Client(c.conn, cfg)
	_ = c.conn.SetDeadline(time.Now().Add(c.effectiveTimeout(10 * time.Second)))
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("双向 TLS 握手失败：%w", err)
	}
	_ = c.conn.SetDeadline(time.Time{})
	c.conn = tlsConn
	return nil
}

func parseCertificates(pemBlocks ...[]byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for _, data := range pemBlocks {
		rest := data
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				certs = append(certs, cert)
			}
		}
	}
	return certs
}

// verifyDeviceCertificateChain verifies that rawCerts chains to the Root CA
// stored in the pairing record. GnoixPair's own records use SHA-256 and go
// through crypto/x509 directly. Records created by Apple's system pairing (and
// older OpenSSL-based pairing tools) sign with SHA-1 RSA, which crypto/x509
// rejects outright, so those fall back to an explicit SHA-1 RSA check.
func verifyDeviceCertificateChain(rawCerts [][]byte, rootCertPEM []byte) error {
	if len(rawCerts) == 0 {
		return errors.New("设备未提供 TLS 证书")
	}
	roots := parseCertificates(rootCertPEM)
	if len(roots) == 0 {
		return errors.New("配对记录中的 RootCertificate 无效，无法校验设备证书")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("解析设备证书失败：%w", err)
	}
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root)
	}
	intermediates := x509.NewCertPool()
	var extra []*x509.Certificate
	for _, raw := range rawCerts[1:] {
		if cert, err := x509.ParseCertificate(raw); err == nil {
			intermediates.AddCert(cert)
			extra = append(extra, cert)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		return nil
	}
	if legacyErr := verifyChainAllowSHA1(leaf, extra, roots, 0); legacyErr != nil {
		return fmt.Errorf("设备证书未通过 RootCA 校验：%w", legacyErr)
	}
	return nil
}

func verifyChainAllowSHA1(cert *x509.Certificate, intermediates, roots []*x509.Certificate, depth int) error {
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errors.New("证书不在有效期内")
	}
	if depth == 0 && !certAllowsServerAuth(cert) {
		return errors.New("设备证书的扩展密钥用法不包含 serverAuth")
	}
	for _, root := range roots {
		if bytes.Equal(root.Raw, cert.Raw) {
			return nil // trust anchor from the pairing record
		}
	}
	if depth >= 5 {
		return errors.New("证书链层级过深")
	}
	parents := make([]*x509.Certificate, 0, len(roots)+len(intermediates))
	parents = append(parents, roots...)
	parents = append(parents, intermediates...)
	var lastErr error = errors.New("未找到签发该证书的 Root CA")
	for _, parent := range parents {
		if bytes.Equal(parent.Raw, cert.Raw) || !parent.IsCA {
			continue
		}
		if parent.KeyUsage != 0 && parent.KeyUsage&x509.KeyUsageCertSign == 0 {
			continue
		}
		if err := verifySignatureAllowSHA1(cert, parent); err != nil {
			lastErr = err
			continue
		}
		if err := verifyChainAllowSHA1(parent, intermediates, roots, depth+1); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return lastErr
}

func certAllowsServerAuth(cert *x509.Certificate) bool {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func verifySignatureAllowSHA1(cert, parent *x509.Certificate) error {
	if cert.SignatureAlgorithm == x509.SHA1WithRSA {
		pub, ok := parent.PublicKey.(*rsa.PublicKey)
		if !ok {
			return errors.New("SHA-1 签名但签发者不是 RSA 公钥")
		}
		digest := sha1.Sum(cert.RawTBSCertificate)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], cert.Signature); err != nil {
			return fmt.Errorf("签名校验失败：%w", err)
		}
		return nil
	}
	return cert.CheckSignatureFrom(parent)
}

// startSessionWithRecord sends StartSession using the pairing record and, when
// the device requires it, upgrades the connection to mutually authenticated
// TLS. It returns the session ID so the caller can send StopSession.
func (c *Client) startSessionWithRecord(record map[string]any) (sessionID string, enableSSL bool, err error) {
	hostID := asString(record["HostID"])
	if hostID == "" {
		return "", false, errors.New("配对记录缺少 HostID")
	}
	req := map[string]any{
		"Request": "StartSession",
		"HostID":  hostID,
	}
	if buid := asString(record["SystemBUID"]); buid != "" {
		req["SystemBUID"] = buid
	}
	resp, err := c.Request(req, 10*time.Second)
	if err != nil {
		return "", false, fmt.Errorf("StartSession 请求失败：%w", err)
	}
	if errStr := asString(resp["Error"]); errStr != "" {
		return "", false, fmt.Errorf("StartSession 被拒：%s", errStr)
	}
	sessionID = asString(resp["SessionID"])
	enableSSL, _ = resp["EnableSessionSSL"].(bool)
	if enableSSL {
		hostCert, _ := record["HostCertificate"].([]byte)
		hostKey, _ := record["HostPrivateKey"].([]byte)
		rootCert, _ := record["RootCertificate"].([]byte)
		if len(hostCert) == 0 || len(hostKey) == 0 {
			return sessionID, enableSSL, errors.New("配对记录缺少 HostCertificate / HostPrivateKey")
		}
		if err := c.UpgradeTLS(hostCert, hostKey, rootCert); err != nil {
			return sessionID, enableSSL, err
		}
	}
	return sessionID, enableSSL, nil
}

// ProbeDeviceInfo queries lockdownd metadata and checks whether the OS holds a
// pairing record. Network (Wi-Fi) connections need an authenticated session
// with the stored record before protected values can be read, mirroring
// idevice_pair's usbmuxd handling.
func ProbeDeviceInfo(dev usbmux.Device) DeviceInfo {
	info := DeviceInfo{
		DeviceID:       dev.DeviceID,
		UDID:           dev.UDID,
		ConnectionType: dev.ConnectionType,
	}
	var record map[string]any
	if _, rec, err := usbmux.ReadPairRecord(dev.UDID); err == nil {
		record = rec
		if hasLockdownKeys(rec) {
			info.HasSystemPairing = true
		}
	}

	c, err := DialUSB(dev.DeviceID)
	if err != nil {
		info.ProbeError = err.Error()
		return info
	}
	defer c.Close()
	c.deadline = time.Now().Add(probeTimeout)

	if _, err := c.QueryType(); err != nil {
		info.ProbeError = err.Error()
		return info
	}
	sessionStarted := false
	if dev.ConnectionType != "USB" && hasLockdownKeys(record) {
		sessionID, _, sessErr := c.startSessionWithRecord(record)
		if sessErr != nil {
			info.ProbeError = sessErr.Error()
		} else {
			sessionStarted = true
			if sessionID != "" {
				defer func() {
					_, _ = c.Request(map[string]any{"Request": "StopSession", "SessionID": sessionID}, 2*time.Second)
				}()
			}
		}
	}
	readString := func(key string, dst *string, reportError bool) {
		v, err := c.GetValue("", key)
		if err != nil {
			if reportError && info.ProbeError == "" {
				info.ProbeError = err.Error()
			}
			return
		}
		if s := asString(v); s != "" {
			*dst = s
		}
	}
	readString("DeviceName", &info.Name, true)
	readString("ProductType", &info.ProductType, true)
	readString("ProductVersion", &info.ProductVersion, true)
	// UDID already comes from usbmuxd; a failure here is not worth a warning.
	readString("UniqueDeviceID", &info.UDID, false)

	// Detect Wi-Fi sync status silently (never pollute ProbeError if old record is stale).
	if sessionStarted {
		if enabled, wErr := c.GetWifiSyncEnabled(); wErr == nil {
			info.WifiSyncEnabled = &enabled
			if enabled {
				info.WifiSyncDetail = "Wi-Fi 同步：已开启"
			} else {
				info.WifiSyncDetail = "Wi-Fi 同步：未开启"
			}
		}
	} else if dev.ConnectionType == "USB" && hasLockdownKeys(record) {
		if sessionID, _, sessErr := c.startSessionWithRecord(record); sessErr == nil {
			if enabled, wErr := c.GetWifiSyncEnabled(); wErr == nil {
				info.WifiSyncEnabled = &enabled
				if enabled {
					info.WifiSyncDetail = "Wi-Fi 同步：已开启"
				} else {
					info.WifiSyncDetail = "Wi-Fi 同步：未开启"
				}
			}
			if sessionID != "" {
				_, _ = c.Request(map[string]any{"Request": "StopSession", "SessionID": sessionID}, 2*time.Second)
			}
		}
	}
	return info
}

// pairDeps bundles the side-effecting steps of pairing so retry/error paths can
// be exercised in unit tests without a physical device.
type pairDeps struct {
	dial       func(deviceID int) (*Client, error)
	readBUID   func() (string, error)
	saveRecord func(deviceID int, udid string, recordXML []byte) error
	verify     func(deviceID int, record map[string]any) (bool, string)
	verifyFull func(deviceID int, record map[string]any) verifyOutcome
	trustWait  time.Duration
	retryDelay time.Duration
}

func defaultPairDeps() pairDeps {
	return pairDeps{
		dial:       DialUSB,
		readBUID:   usbmux.ReadBUID,
		saveRecord: usbmux.SavePairRecord,
		verifyFull: func(deviceID int, record map[string]any) verifyOutcome {
			return verifySessionTLSWithOptions(deviceID, record, true)
		},
	}
}

// PairAndExport performs an independent Classic Lockdown USB pairing (fresh HostID + certs),
// verifies StartSession + mutual TLS with the new credentials, and installs the new
// record as this computer's active pairing record in usbmuxd before returning it.
func PairAndExport(ctx context.Context, deviceID int, onProgress func(stage, message string)) (*ExportResult, error) {
	return pairAndExport(ctx, deviceID, defaultPairDeps(), onProgress)
}

func pairAndExport(ctx context.Context, deviceID int, deps pairDeps, onProgress func(stage, message string)) (*ExportResult, error) {
	report := func(stage, msg string) {
		if onProgress != nil {
			onProgress(stage, msg)
		}
	}
	trustWait := deps.trustWait
	if trustWait <= 0 {
		trustWait = defaultTrustWait
	}
	retryDelay := deps.retryDelay
	if retryDelay <= 0 {
		retryDelay = defaultRetryDelay
	}

	report("connecting", "正在通过 USB 连接设备 lockdownd:62078...")
	c, err := deps.dial(deviceID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if c != nil {
			c.Close()
		}
	}()

	if _, err := c.QueryType(); err != nil {
		return nil, err
	}

	udid := getString(c, "UniqueDeviceID")
	name := getString(c, "DeviceName")
	productType := getString(c, "ProductType")
	productVersion := getString(c, "ProductVersion")
	wifiMAC := getString(c, "WiFiAddress")

	pubKeyVal, err := c.GetValue("", "DevicePublicKey")
	if err != nil {
		return nil, fmt.Errorf("读取 DevicePublicKey 失败（请确认手机已解锁）：%w", err)
	}
	devicePubKeyPEM, ok := pubKeyVal.([]byte)
	if !ok || len(devicePubKeyPEM) == 0 {
		return nil, errors.New("设备返回的 DevicePublicKey 格式无效或为空")
	}

	systemBUID, err := deps.readBUID()
	if err != nil || systemBUID == "" {
		systemBUID = newUUID()
	}
	hostID := newUUID()

	report("generating", "正在生成独立 RSA-2048 根证书、主机证书与设备证书...")
	bundle, err := GeneratePairCertificates(devicePubKeyPEM)
	if err != nil {
		return nil, err
	}

	// Never send HostPrivateKey or RootPrivateKey to the device!
	pairReq := map[string]any{
		"Request":         "Pair",
		"ProtocolVersion": "2",
		"PairingOptions": map[string]any{
			"ExtendedPairingErrors": true,
		},
		"PairRecord": map[string]any{
			"DeviceCertificate": bundle.DeviceCertPEM,
			"HostCertificate":   bundle.HostCertPEM,
			"RootCertificate":   bundle.RootCertPEM,
			"HostID":            hostID,
			"SystemBUID":        systemBUID,
		},
	}

	deadline := time.Now().Add(trustWait)
	var escrowBag []byte
	paired := false

	for {
		if err := ctx.Err(); err != nil {
			return nil, errors.New("配对已取消")
		}

		// (Re)connect after a dropped connection. idevice_pair keeps sending
		// Pair on the existing connection while the dialog is pending; when the
		// transport itself fails we reconnect first, and a failed dial must
		// never leave a nil client behind.
		if c == nil {
			nc, dialErr := deps.dial(deviceID)
			if dialErr == nil {
				if _, queryErr := nc.QueryType(); queryErr == nil {
					c = nc
				} else {
					nc.Close()
					dialErr = queryErr
				}
			}
			if c == nil {
				if time.Now().After(deadline) {
					return nil, fmt.Errorf("等待信任超时（%s），且设备连接已断开：%w", trustWait, dialErr)
				}
				report("waiting_trust", "与设备的连接已断开，正在等待设备重新连接（请重新插线并解锁屏幕）...")
				if !sleepCtx(ctx, retryDelay) {
					return nil, errors.New("配对已取消")
				}
				continue
			}
		}

		resp, reqErr := c.Request(pairReq, 15*time.Second)
		if reqErr != nil {
			if time.Now().After(deadline) {
				return nil, fmt.Errorf("Pair 请求失败：%w", reqErr)
			}
			report("waiting_trust", "等待设备响应（如手机弹出提示，请解锁并点击「信任此电脑」后输入锁屏密码）...")
			c.Close()
			c = nil
			if !sleepCtx(ctx, retryDelay) {
				return nil, errors.New("配对已取消")
			}
			continue
		}

		errCode := asString(resp["Error"])
		if errCode == "" {
			if bag, ok := resp["EscrowBag"].([]byte); ok && len(bag) > 0 {
				escrowBag = bag
			}
			paired = true
			break
		}

		switch errCode {
		case "PairingDialogResponsePending":
			report("waiting_trust", "请在 iPhone 屏幕上点击「信任」，然后输入锁屏密码...")
		case "PasswordProtected":
			report("waiting_trust", "iPhone 当前处于锁屏状态，请先解锁屏幕并点击「信任」...")
		case "UserDeniedPairing":
			return nil, errors.New("用户在 iPhone 上拒绝了信任请求（UserDeniedPairing）")
		case "InvalidHostID":
			return nil, errors.New("设备拒绝了 HostID（InvalidHostID）")
		case "PairingProhibitedOverThisConnection", "GetProhibited":
			return nil, fmt.Errorf("设备不允许在当前连接上配对（%s），请解锁设备并确认已允许 USB 配件访问后重试", errCode)
		case "PairingFailed":
			return nil, errors.New("设备返回 PairingFailed，配对失败，请重新插线后重试")
		default:
			return nil, fmt.Errorf("设备返回配对错误：%s", errCode)
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("等待用户在 iPhone 上点击「信任」超时（%s）", trustWait)
		}
		if !sleepCtx(ctx, retryDelay) {
			return nil, errors.New("配对已取消")
		}
	}
	if !paired {
		return nil, errors.New("配对未完成")
	}

	if wifiMAC == "" {
		wifiMAC = getString(c, "WiFiAddress")
	}
	if name == "" {
		name = getString(c, "DeviceName")
	}
	if udid == "" {
		udid = getString(c, "UniqueDeviceID")
	}

	record := map[string]any{
		"DeviceCertificate": bundle.DeviceCertPEM,
		"HostCertificate":   bundle.HostCertPEM,
		"HostPrivateKey":    bundle.HostKeyPEM,
		"RootCertificate":   bundle.RootCertPEM,
		"RootPrivateKey":    bundle.RootKeyPEM,
		"HostID":            hostID,
		"SystemBUID":        systemBUID,
	}
	if udid != "" {
		record["UDID"] = udid
	}
	if wifiMAC != "" {
		record["WiFiMACAddress"] = wifiMAC
	}
	if len(escrowBag) > 0 {
		record["EscrowBag"] = escrowBag
	}

	xmlBytes, err := plist.EncodeXML(record)
	if err != nil {
		return nil, fmt.Errorf("编码配对 plist 失败：%w", err)
	}

	report("verifying", "配对成功，正在用新生成的凭证验证 StartSession + 双向 TLS，并自动开启 Wi-Fi 同步...")
	var vo verifyOutcome
	if deps.verifyFull != nil {
		vo = deps.verifyFull(deviceID, record)
	} else if deps.verify != nil {
		vo.verified, vo.detail = deps.verify(deviceID, record)
	}
	verified, detail := vo.verified, vo.detail
	if verified {
		report("saving", "配对成功，正在写入本机 usbmuxd 活动配对记录...")
	} else {
		report("saving", "在线校验未通过（"+detail+"），仍会保存并导出配对记录，避免已生成的凭证丢失...")
	}

	// Pair alone only leaves the device-side trust record. The OS pairing
	// service still holds the old per-device record until this call; a later
	// reconnect would then re-apply the old pairing and overwrite the HostID we
	// just created. Persist our fresh record BEFORE handing the file to the user.
	// This also runs when the online check failed: the device already trusts the
	// new HostID, so dropping the new record would leave phone and host out of
	// sync (previously the keys were simply lost on a transient check failure).
	if err := deps.saveRecord(deviceID, udid, xmlBytes); err != nil {
		return nil, fmt.Errorf("设备已配对成功，但把新配对记录写入本机 usbmuxd 失败：%w。请确认 Apple Mobile Device Service（Windows）或 usbmuxd 正常运行后重新执行配对", err)
	}

	verifyDetail := detail + "；新记录已写入本机 usbmuxd，重新连接电脑不会回退到旧 HostID"
	if !verified {
		verifyDetail = "在线校验未通过：" + detail + "；新记录已写入本机 usbmuxd，建议重新插拔数据线后重试，或直接在 Gnoix 中验证"
	}

	fileName := safeFileName(udid) + ".mobiledevicepairing"
	return &ExportResult{
		UDID:            udid,
		DeviceName:      name,
		ProductType:     productType,
		ProductVersion:  productVersion,
		HostID:          hostID,
		SystemBUID:      systemBUID,
		FileName:        fileName,
		PlistXML:        xmlBytes,
		VerifiedTLS:     verified,
		VerifyDetail:    verifyDetail,
		WifiSyncEnabled: vo.wifiSyncEnabled,
		WifiSyncDetail:  vo.wifiSyncDetail,
		HasEscrowBag:    len(escrowBag) > 0,
		Source:          "new_pair",
	}, nil
}

// ReadSystemPairRecord exports the OS-stored Classic Lockdown record from usbmuxd,
// normalizes it to canonical XML plist, and verifies StartSession + mTLS if deviceID > 0.
func ReadSystemPairRecord(udid string, deviceID int) (*ExportResult, error) {
	_, record, err := usbmux.ReadPairRecord(udid)
	if err != nil {
		return nil, err
	}
	if !hasLockdownKeys(record) {
		return nil, errors.New("系统配对记录缺少 HostCertificate / HostPrivateKey / HostID")
	}
	if asString(record["UDID"]) == "" && udid != "" {
		record["UDID"] = udid
	}
	xmlBytes, err := plist.EncodeXML(record)
	if err != nil {
		return nil, fmt.Errorf("编码 XML plist 失败：%w", err)
	}

	res := &ExportResult{
		UDID:       asString(record["UDID"]),
		HostID:     asString(record["HostID"]),
		SystemBUID: asString(record["SystemBUID"]),
		FileName:   safeFileName(udid) + ".mobiledevicepairing",
		PlistXML:   xmlBytes,
		Source:     "system_record",
	}
	if bag, ok := record["EscrowBag"].([]byte); ok && len(bag) > 0 {
		res.HasEscrowBag = true
	}

	if deviceID > 0 {
		if info := ProbeDeviceInfo(usbmux.Device{DeviceID: deviceID, UDID: udid}); info.ProbeError == "" {
			res.DeviceName = info.Name
			res.ProductType = info.ProductType
			res.ProductVersion = info.ProductVersion
		}
		vo := verifySessionTLSWithOptions(deviceID, record, false)
		res.VerifiedTLS = vo.verified
		res.VerifyDetail = vo.detail
		res.WifiSyncEnabled = vo.wifiSyncEnabled
		res.WifiSyncDetail = vo.wifiSyncDetail
	} else {
		res.VerifyDetail = "未提供活跃 USB deviceId，跳过在线 TLS 校验"
	}
	if !res.VerifiedTLS && deviceID > 0 {
		res.VerifyDetail = "在线校验未通过：" + res.VerifyDetail
	}
	return res, nil
}

// EnableWifiSync enables wireless lockdown (EnableWifiConnections=true) on the
// USB-connected device using the existing pairing record in usbmuxd.
func EnableWifiSync(deviceID int, udid string) (bool, string, error) {
	_, record, err := usbmux.ReadPairRecord(udid)
	if err != nil {
		return false, "", fmt.Errorf("读取本机配对记录失败：%w", err)
	}
	if !hasLockdownKeys(record) {
		return false, "", errors.New("本机配对记录缺少 HostCertificate / HostPrivateKey / HostID，请先完成配对")
	}

	c, err := DialUSB(deviceID)
	if err != nil {
		return false, "", fmt.Errorf("连接设备 62078 失败：%w", err)
	}
	defer c.Close()
	c.deadline = time.Now().Add(verifyTimeout)

	if _, err := c.QueryType(); err != nil {
		return false, "", fmt.Errorf("QueryType 失败：%w", err)
	}
	sessionID, _, err := c.startSessionWithRecord(record)
	if err != nil {
		return false, "", err
	}
	if sessionID != "" {
		defer func() {
			_, _ = c.Request(map[string]any{
				"Request":   "StopSession",
				"SessionID": sessionID,
			}, 4*time.Second)
		}()
	}

	enabledPtr, detail := checkOrEnableWifiSync(c, true)
	enabled := enabledPtr != nil && *enabledPtr
	if !enabled {
		return false, detail, errors.New(detail)
	}
	return true, detail, nil
}

func verifySessionTLS(deviceID int, record map[string]any) (bool, string) {
	vo := verifySessionTLSWithOptions(deviceID, record, false)
	return vo.verified, vo.detail
}

func verifySessionTLSWithOptions(deviceID int, record map[string]any, autoEnableWifiSync bool) verifyOutcome {
	hostID := asString(record["HostID"])
	hostCert, _ := record["HostCertificate"].([]byte)
	hostKey, _ := record["HostPrivateKey"].([]byte)
	rootCert, _ := record["RootCertificate"].([]byte)
	if hostID == "" || len(hostCert) == 0 || len(hostKey) == 0 {
		return verifyOutcome{detail: "记录缺少 HostID / HostCertificate / HostPrivateKey"}
	}
	if len(rootCert) == 0 {
		return verifyOutcome{detail: "记录缺少 RootCertificate，无法校验设备证书"}
	}

	c, err := DialUSB(deviceID)
	if err != nil {
		return verifyOutcome{detail: fmt.Sprintf("连接 62078 校验失败：%v", err)}
	}
	defer c.Close()
	c.deadline = time.Now().Add(verifyTimeout)

	if _, err := c.QueryType(); err != nil {
		return verifyOutcome{detail: fmt.Sprintf("QueryType 校验失败：%v", err)}
	}

	sessionID, enableSSL, err := c.startSessionWithRecord(record)
	if err != nil {
		return verifyOutcome{detail: err.Error()}
	}
	if !enableSSL {
		return verifyOutcome{detail: "设备未启用会话 SSL（EnableSessionSSL=false），未完成双向 TLS 校验"}
	}
	devNameVal, err := c.GetValue("", "DeviceName")
	var wifiEnabled *bool
	var wifiDetail string
	if err == nil {
		wifiEnabled, wifiDetail = checkOrEnableWifiSync(c, autoEnableWifiSync)
	}
	if sessionID != "" {
		_, _ = c.Request(map[string]any{
			"Request":   "StopSession",
			"SessionID": sessionID,
		}, 4*time.Second)
	}
	if err != nil {
		return verifyOutcome{detail: fmt.Sprintf("TLS 内读取 DeviceName 失败：%v", err)}
	}
	return verifyOutcome{
		verified:        true,
		detail:          fmt.Sprintf("StartSession + 双向 TLS 校验通过（设备：%s，设备证书已通过 RootCA 校验）", asString(devNameVal)),
		wifiSyncEnabled: wifiEnabled,
		wifiSyncDetail:  wifiDetail,
	}
}

func hasLockdownKeys(record map[string]any) bool {
	if record == nil {
		return false
	}
	cert, _ := record["HostCertificate"].([]byte)
	key, _ := record["HostPrivateKey"].([]byte)
	return len(cert) > 0 && len(key) > 0 && asString(record["HostID"]) != ""
}

func getString(c *Client, key string) string {
	v, err := c.GetValue("", key)
	if err != nil {
		return ""
	}
	return asString(v)
}

func asString(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func safeFileName(udid string) string {
	if udid == "" {
		return "gnoix_device"
	}
	var sb strings.Builder
	for _, r := range udid {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
	}
	if sb.Len() == 0 {
		return "gnoix_device"
	}
	return sb.String()
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X",
		binary.BigEndian.Uint32(b[0:4]),
		binary.BigEndian.Uint16(b[4:6]),
		binary.BigEndian.Uint16(b[6:8]),
		binary.BigEndian.Uint16(b[8:10]),
		b[10:16])
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
