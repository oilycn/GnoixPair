package usbmux

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func runSavePairRecordTest(t *testing.T, resultCode int) ([]byte, error) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	record := []byte("<plist><dict><key>HostID</key><string>test-host</string></dict></plist>")
	serverErr := make(chan error, 1)
	go func() {
		_ = server.SetDeadline(time.Now().Add(3 * time.Second))
		req, err := recvPacket(server)
		if err != nil {
			serverErr <- err
			return
		}
		if got := strFromAny(req["MessageType"]); got != "SavePairRecord" {
			serverErr <- &testError{"unexpected MessageType: " + got}
			return
		}
		if got := strFromAny(req["PairRecordID"]); got != "test-udid" {
			serverErr <- &testError{"unexpected PairRecordID: " + got}
			return
		}
		if got := intFromAny(req["DeviceID"]); got != 42 {
			serverErr <- &testError{"unexpected DeviceID"}
			return
		}
		data, _ := req["PairRecordData"].([]byte)
		if !bytes.Equal(data, record) {
			serverErr <- &testError{"PairRecordData was not forwarded byte-for-byte"}
			return
		}
		if err := sendPacket(server, map[string]any{"MessageType": "Result", "Number": resultCode}); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	err := savePairRecord(client, 42, "test-udid", record)
	if got := <-serverErr; got != nil {
		t.Fatalf("fake usbmuxd: %v", got)
	}
	return record, err
}

func TestSavePairRecordForwardsFullRecordAndAcceptsSuccess(t *testing.T) {
	record, err := runSavePairRecordTest(t, 0)
	if err != nil {
		t.Fatalf("savePairRecord returned error: %v", err)
	}
	if len(record) == 0 {
		t.Fatal("expected non-empty pairing record")
	}
}

func TestSavePairRecordReportsUsbmuxdRejection(t *testing.T) {
	_, err := runSavePairRecordTest(t, 5)
	if err == nil {
		t.Fatal("expected an error for a non-zero usbmuxd result")
	}
}

func TestSavePairRecordRejectsIncompleteInput(t *testing.T) {
	if err := SavePairRecord(0, "test-udid", []byte("record")); err == nil {
		t.Fatal("expected invalid DeviceID to be rejected")
	}
	if err := SavePairRecord(1, "", []byte("record")); err == nil {
		t.Fatal("expected empty UDID to be rejected")
	}
	if err := SavePairRecord(1, "test-udid", nil); err == nil {
		t.Fatal("expected empty record to be rejected")
	}
}

type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }
