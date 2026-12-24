package usbmux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"time"

	"gnoixpair/internal/plist"
)

const (
	protocolVersionPlist = 1
	messageTypePlist     = 8
	clientVersionString  = "GnoixPair/1.0"
	progName             = "GnoixPair"
)

var globalTag uint32 = 1

// Device represents an entry returned by usbmuxd ListDevices.
type Device struct {
	DeviceID       int    `json:"deviceId"`
	UDID           string `json:"udid"`
	ProductID      int    `json:"productId"`
	ConnectionType string `json:"connectionType"`
}

func dial() (net.Conn, error) {
	var conn net.Conn
	var err error
	if runtime.GOOS == "windows" {
		conn, err = net.DialTimeout("tcp", "127.0.0.1:27015", 5*time.Second)
	} else {
		conn, err = net.DialTimeout("unix", "/var/run/usbmuxd", 5*time.Second)
	}
	if err != nil {
		if runtime.GOOS == "windows" {
			return nil, fmt.Errorf("无法连接 usbmuxd (127.0.0.1:27015)：%w。请先安装 Apple Devices / iTunes 并确保 Apple Mobile Device Service 正在运行", err)
		}
		return nil, fmt.Errorf("无法连接 usbmuxd (/var/run/usbmuxd)：%w。请确认系统设备服务正常且未受沙箱限制", err)
	}
	return conn, nil
}

func sendPacket(conn net.Conn, payload map[string]any) error {
	payload["ClientVersionString"] = clientVersionString
	payload["ProgName"] = progName
	if _, ok := payload["kLibUSBMuxVersion"]; !ok {
		payload["kLibUSBMuxVersion"] = 3
	}
	body, err := plist.EncodeXML(payload)
	if err != nil {
		return err
	}
	tag := atomic.AddUint32(&globalTag, 1)
	header := make([]byte, 16)
	binary.LittleEndian.PutUint32(header[0:4], uint32(16+len(body)))
	binary.LittleEndian.PutUint32(header[4:8], protocolVersionPlist)
	binary.LittleEndian.PutUint32(header[8:12], messageTypePlist)
	binary.LittleEndian.PutUint32(header[12:16], tag)

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(header); err != nil {
		return fmt.Errorf("usbmuxd 写入头部失败：%w", err)
	}
	if _, err := conn.Write(body); err != nil {
		return fmt.Errorf("usbmuxd 写入数据失败：%w", err)
	}
	return nil
}

func recvPacket(conn net.Conn) (map[string]any, error) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 16)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("usbmuxd 读取头部失败：%w", err)
	}
	totalLen := binary.LittleEndian.Uint32(header[0:4])
	if totalLen < 16 || totalLen > 16*1024*1024 {
		return nil, fmt.Errorf("usbmuxd 响应长度异常：%d", totalLen)
	}
	body := make([]byte, totalLen-16)
	if len(body) > 0 {
		if _, err := io.ReadFull(conn, body); err != nil {
			return nil, fmt.Errorf("usbmuxd 读取数据失败：%w", err)
		}
	}
	decoded, err := plist.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("usbmuxd 解析 plist 失败：%w", err)
	}
	m, ok := decoded.(map[string]any)
	if !ok {
		return nil, errors.New("usbmuxd 响应不是字典")
	}
	return m, nil
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	default:
		return 0
	}
}

func strFromAny(v any) string {
	s, _ := v.(string)
	return s
}

// ListDevices queries usbmuxd for connected devices (USB first).
func ListDevices() ([]Device, error) {
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := sendPacket(conn, map[string]any{"MessageType": "ListDevices"}); err != nil {
		return nil, err
	}
	resp, err := recvPacket(conn)
	if err != nil {
		return nil, err
	}
	rawList, _ := resp["DeviceList"].([]any)
	var usb, other []Device
	for _, entry := range rawList {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		props, _ := m["Properties"].(map[string]any)
		if props == nil {
			continue
		}
		dev := Device{
			DeviceID:       intFromAny(m["DeviceID"]),
			UDID:           strFromAny(props["SerialNumber"]),
			ProductID:      intFromAny(props["ProductID"]),
			ConnectionType: strFromAny(props["ConnectionType"]),
		}
		if dev.DeviceID <= 0 || dev.UDID == "" {
			continue
		}
		if dev.ConnectionType == "USB" {
			usb = append(usb, dev)
		} else {
			other = append(other, dev)
		}
	}
	return append(usb, other...), nil
}

// ReadBUID reads the host SystemBUID from usbmuxd.
func ReadBUID() (string, error) {
	conn, err := dial()
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if err := sendPacket(conn, map[string]any{"MessageType": "ReadBUID"}); err != nil {
		return "", err
	}
	resp, err := recvPacket(conn)
	if err != nil {
		return "", err
	}
	buid := strFromAny(resp["BUID"])
	if buid == "" {
		return "", errors.New("usbmuxd 未返回 BUID")
	}
	return buid, nil
}

// ReadPairRecord reads the existing Classic Lockdown pair record stored by the OS for udid.
func ReadPairRecord(udid string) ([]byte, map[string]any, error) {
	conn, err := dial()
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	if err := sendPacket(conn, map[string]any{
		"MessageType":  "ReadPairRecord",
		"PairRecordID": udid,
	}); err != nil {
		return nil, nil, err
	}
	resp, err := recvPacket(conn)
	if err != nil {
		return nil, nil, err
	}
	if msgType := strFromAny(resp["MessageType"]); msgType == "Result" {
		num := intFromAny(resp["Number"])
		if num != 0 {
			return nil, nil, fmt.Errorf("未找到系统配对记录 (usbmuxd code=%d)", num)
		}
	}
	rawData, ok := resp["PairRecordData"].([]byte)
	if !ok || len(rawData) == 0 {
		return nil, nil, errors.New("系统未保存该设备的 Classic 配对记录")
	}
	decoded, err := plist.Decode(rawData)
	if err != nil {
		return nil, nil, fmt.Errorf("解析系统配对记录失败：%w", err)
	}
	record, ok := decoded.(map[string]any)
	if !ok {
		return nil, nil, errors.New("系统配对记录格式异常")
	}
	return rawData, record, nil
}

// SavePairRecord installs recordXML as the active Classic Lockdown pairing
// record of this computer for udid.
//
// Pairing directly with the device is not enough on Windows: Apple Mobile
// Device Service / usbmuxd keeps its own per-device record. If the new
// GnoixPair record is not saved there, the next USB reconnect makes Apple's
// service apply its older record again and the device drops the fresh HostID.
// Gnoix then receives InvalidHostID while the exported file itself was valid
// when it was created.
func SavePairRecord(deviceID int, udid string, recordXML []byte) error {
	if deviceID <= 0 || udid == "" || len(recordXML) == 0 {
		return errors.New("保存配对记录参数不完整")
	}

	conn, err := dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	return savePairRecord(conn, deviceID, udid, recordXML)
}

func savePairRecord(conn net.Conn, deviceID int, udid string, recordXML []byte) error {
	if err := sendPacket(conn, map[string]any{
		"MessageType":    "SavePairRecord",
		"PairRecordID":   udid,
		"DeviceID":       deviceID,
		"PairRecordData": recordXML,
	}); err != nil {
		return err
	}
	resp, err := recvPacket(conn)
	if err != nil {
		return err
	}
	if msgType := strFromAny(resp["MessageType"]); msgType == "Result" {
		if num := intFromAny(resp["Number"]); num != 0 {
			return fmt.Errorf("usbmuxd 拒绝保存配对记录 (code=%d)", num)
		}
		return nil
	}
	if errText := strFromAny(resp["Error"]); errText != "" {
		return fmt.Errorf("usbmuxd 保存配对记录失败：%s", errText)
	}
	return fmt.Errorf("usbmuxd SavePairRecord 响应异常：%v", resp["MessageType"])
}

// Connect opens a raw TCP tunnel via usbmuxd to the given device port.
func Connect(deviceID int, port uint16) (net.Conn, error) {
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	// CRITICAL: usbmuxd expects PortNumber in network byte order (big-endian swapped).
	portSwapped := int((port >> 8) | (port << 8))
	if err := sendPacket(conn, map[string]any{
		"MessageType": "Connect",
		"DeviceID":    deviceID,
		"PortNumber":  portSwapped,
	}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, err := recvPacket(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if strFromAny(resp["MessageType"]) != "Result" {
		_ = conn.Close()
		return nil, fmt.Errorf("usbmuxd Connect 响应异常：%v", resp["MessageType"])
	}
	num := intFromAny(resp["Number"])
	if num != 0 {
		_ = conn.Close()
		switch num {
		case 2:
			return nil, fmt.Errorf("设备已断开连接 (code=2)")
		case 3:
			return nil, fmt.Errorf("设备端口 %d 拒绝连接 (code=3)", port)
		default:
			return nil, fmt.Errorf("usbmuxd Connect 失败 (code=%d)", num)
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
