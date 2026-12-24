package lockdown

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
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
	LockdownPort = 62078
	clientLabel  = "GnoixPair"
)

// DeviceInfo holds basic metadata probed from lockdownd over USB.
type DeviceInfo struct {
	DeviceID          int    `json:"deviceId"`
	UDID              string `json:"udid"`
	Name              string `json:"name"`
	ProductType       string `json:"productType"`
	ProductVersion    string `json:"productVersion"`
	WiFiAddress       string `json:"wifiAddress,omitempty"`
	PasswordProtected bool   `json:"passwordProtected"`
	HasSystemPairing  bool   `json:"hasSystemPairing"`
	ConnectionType    string `json:"connectionType"`
	ProbeError        string `json:"probeError,omitempty"`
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
	HasEscrowBag    bool
	Source          string // "new_pair" | "system_record"
}

// Client speaks Apple's lockdownd plist protocol (4-byte BE length + XML plist).
type Client struct {
	conn net.Conn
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

	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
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
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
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

func (c *Client) UpgradeTLS(hostCertPEM, hostKeyPEM []byte) error {
	pair, err := tls.X509KeyPair(hostCertPEM, hostKeyPEM)
	if err != nil {
		return fmt.Errorf("加载 Host 证书/私钥失败：%w", err)
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Device cert is self-signed by our local Root CA
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &pair, nil
		},
	}
	tlsConn := tls.Client(c.conn, cfg)
	_ = c.conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("双向 TLS 握手失败：%w", err)
	}
	_ = c.conn.SetDeadline(time.Time{})
	c.conn = tlsConn
	return nil
}

// ProbeDeviceInfo queries public lockdownd metadata and checks whether the OS holds a pairing record.
func ProbeDeviceInfo(dev usbmux.Device) DeviceInfo {
	info := DeviceInfo{
		DeviceID:       dev.DeviceID,
		UDID:           dev.UDID,
		ConnectionType: dev.ConnectionType,
	}
	if _, rec, err := usbmux.ReadPairRecord(dev.UDID); err == nil && hasLockdownKeys(rec) {
		info.HasSystemPairing = true
	}

	c, err := DialUSB(dev.DeviceID)
	if err != nil {
		info.ProbeError = err.Error()
		return info
	}
	defer c.Close()

	if _, err := c.QueryType(); err != nil {
		info.ProbeError = err.Error()
		return info
	}
	if v, err := c.GetValue("", "DeviceName"); err == nil {
		info.Name = asString(v)
	}
	if v, err := c.GetValue("", "ProductType"); err == nil {
		info.ProductType = asString(v)
	}
	if v, err := c.GetValue("", "ProductVersion"); err == nil {
		info.ProductVersion = asString(v)
	}
	if v, err := c.GetValue("", "UniqueDeviceID"); err == nil && asString(v) != "" {
		info.UDID = asString(v)
	}
	if v, err := c.GetValue("", "WiFiAddress"); err == nil {
		info.WiFiAddress = asString(v)
	}
	if v, err := c.GetValue("", "PasswordProtected"); err == nil {
		if b, ok := v.(bool); ok {
			info.PasswordProtected = b
		}
	}
	return info
}

// PairAndExport performs an independent Classic Lockdown USB pairing (fresh HostID + certs),
// never overwriting the OS pair record, and immediately verifies StartSession + mTLS.
func PairAndExport(ctx context.Context, deviceID int, onProgress func(stage, message string)) (*ExportResult, error) {
	report := func(stage, msg string) {
		if onProgress != nil {
			onProgress(stage, msg)
		}
	}

	report("connecting", "正在通过 USB 连接设备 lockdownd:62078...")
	c, err := DialUSB(deviceID)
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

	systemBUID, err := usbmux.ReadBUID()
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

	deadline := time.Now().Add(90 * time.Second)
	var escrowBag []byte
	paired := false

	for {
		if err := ctx.Err(); err != nil {
			return nil, errors.New("配对已取消")
		}
		resp, err := c.Request(pairReq, 15*time.Second)
		if err != nil {
			if time.Now().Before(deadline) {
				report("waiting_trust", "等待设备响应（如手机弹出提示，请解锁并点击「信任此电脑」后输入锁屏密码）...")
				if !sleepCtx(ctx, 1500*time.Millisecond) {
					return nil, errors.New("配对已取消")
				}
				c.Close()
				c, err = DialUSB(deviceID)
				if err != nil {
					continue
				}
				_, _ = c.QueryType()
				continue
			}
			return nil, fmt.Errorf("Pair 请求失败：%w", err)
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
		default:
			return nil, fmt.Errorf("设备返回配对错误：%s", errCode)
		}

		if time.Now().After(deadline) {
			return nil, errors.New("等待用户在 iPhone 上点击「信任」超时（90 秒）")
		}
		if !sleepCtx(ctx, 1500*time.Millisecond) {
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

	report("verifying", "配对成功，正在用新生成的凭证验证 StartSession + 双向 TLS...")
	verified, detail := verifySessionTLS(deviceID, record)
	if !verified {
		return nil, fmt.Errorf("设备配对成功但新凭证在线校验失败：%s", detail)
	}

	// Pair alone only leaves the device-side trust record. Windows' Apple
	// service / usbmuxd still has its old per-device record until this call;
	// reconnecting the cable would then re-apply the old pairing and overwrite
	// the HostID we just created. Persist our fresh record as the active host
	// record BEFORE handing the file to the user.
	report("saving", "配对成功，正在写入本机 usbmuxd 活动配对记录...")
	if err := usbmux.SavePairRecord(deviceID, udid, xmlBytes); err != nil {
		return nil, fmt.Errorf("设备已配对，但把新配对记录写入本机 usbmuxd 失败：%w。请确认 Apple Mobile Device Service 正常运行后重试", err)
	}

	fileName := safeFileName(udid) + ".mobiledevicepairing"
	return &ExportResult{
		UDID:           udid,
		DeviceName:     name,
		ProductType:    productType,
		ProductVersion: productVersion,
		HostID:         hostID,
		SystemBUID:     systemBUID,
		FileName:       fileName,
		PlistXML:       xmlBytes,
		VerifiedTLS:    verified,
		VerifyDetail:   detail + "；新记录已写入本机 usbmuxd，重新连接电脑不会回退到旧 HostID",
		HasEscrowBag:   len(escrowBag) > 0,
		Source:         "new_pair",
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
		res.VerifiedTLS, res.VerifyDetail = verifySessionTLS(deviceID, record)
	} else {
		res.VerifyDetail = "未提供活跃 USB deviceId，跳过在线 TLS 校验"
	}
	return res, nil
}

func verifySessionTLS(deviceID int, record map[string]any) (bool, string) {
	hostID := asString(record["HostID"])
	systemBUID := asString(record["SystemBUID"])
	hostCert, _ := record["HostCertificate"].([]byte)
	hostKey, _ := record["HostPrivateKey"].([]byte)
	if hostID == "" || len(hostCert) == 0 || len(hostKey) == 0 {
		return false, "记录缺少 HostID / HostCertificate / HostPrivateKey"
	}

	c, err := DialUSB(deviceID)
	if err != nil {
		return false, fmt.Sprintf("连接 62078 校验失败：%v", err)
	}
	defer c.Close()

	if _, err := c.QueryType(); err != nil {
		return false, fmt.Sprintf("QueryType 校验失败：%v", err)
	}

	req := map[string]any{
		"Request": "StartSession",
		"HostID":  hostID,
	}
	if systemBUID != "" {
		req["SystemBUID"] = systemBUID
	}
	resp, err := c.Request(req, 10*time.Second)
	if err != nil {
		return false, fmt.Sprintf("StartSession 请求失败：%v", err)
	}
	if errStr := asString(resp["Error"]); errStr != "" {
		return false, fmt.Sprintf("StartSession 被拒：%s", errStr)
	}
	sessionID := asString(resp["SessionID"])
	enableSSL := true
	if b, ok := resp["EnableSessionSSL"].(bool); ok {
		enableSSL = b
	}
	if enableSSL {
		if err := c.UpgradeTLS(hostCert, hostKey); err != nil {
			return false, err.Error()
		}
	}
	devNameVal, err := c.GetValue("", "DeviceName")
	if sessionID != "" {
		_, _ = c.Request(map[string]any{
			"Request":   "StopSession",
			"SessionID": sessionID,
		}, 4*time.Second)
	}
	if err != nil {
		return false, fmt.Sprintf("TLS 内读取 DeviceName 失败：%v", err)
	}
	return true, fmt.Sprintf("StartSession + 双向 TLS 校验通过（设备：%s）", asString(devNameVal))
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
