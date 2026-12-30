package lockdown

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"gnoixpair/internal/plist"
)

// fakeLockdownd serves the lockdownd plist framing on the far end of a net.Pipe.
// handler returns (response, true) to reply, or (nil, false) to drop the connection.
func fakeLockdownd(t *testing.T, handler func(req map[string]any) (map[string]any, bool)) (*Client, func()) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverConn.Close()
		for {
			header := make([]byte, 4)
			if _, err := io.ReadFull(serverConn, header); err != nil {
				return
			}
			length := binary.BigEndian.Uint32(header)
			if length == 0 || length > 1024*1024 {
				return
			}
			body := make([]byte, length)
			if _, err := io.ReadFull(serverConn, body); err != nil {
				return
			}
			val, err := plist.Decode(body)
			if err != nil {
				return
			}
			req, ok := val.(map[string]any)
			if !ok {
				return
			}
			resp, keep := handler(req)
			if !keep {
				return
			}
			out, err := plist.EncodeXML(resp)
			if err != nil {
				return
			}
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(out)))
			_ = serverConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := serverConn.Write(hdr[:]); err != nil {
				return
			}
			if _, err := serverConn.Write(out); err != nil {
				return
			}
		}
	}()
	return &Client{conn: clientConn}, func() {
		_ = clientConn.Close()
		<-done
	}
}

func newTestDeviceKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test device key: %v", err)
	}
	der := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der})
	return key, pubPEM
}

func fakeLockdownHandler(devicePubPEM []byte, onPair func(req map[string]any) (map[string]any, bool)) func(map[string]any) (map[string]any, bool) {
	return func(req map[string]any) (map[string]any, bool) {
		switch req["Request"] {
		case "QueryType":
			return map[string]any{"Type": "com.apple.mobile.lockdown"}, true
		case "GetValue":
			switch req["Key"] {
			case "UniqueDeviceID":
				return map[string]any{"Value": "00008110-TESTUDID"}, true
			case "DeviceName":
				return map[string]any{"Value": "Test iPhone"}, true
			case "ProductType":
				return map[string]any{"Value": "iPhone15,2"}, true
			case "ProductVersion":
				return map[string]any{"Value": "17.5"}, true
			case "WiFiAddress":
				return map[string]any{"Value": "AA:BB:CC:DD:EE:FF"}, true
			case "DevicePublicKey":
				return map[string]any{"Value": devicePubPEM}, true
			}
		case "Pair":
			return onPair(req)
		}
		return map[string]any{"Error": "UnknownRequest"}, true
	}
}

func TestPairAndExportRetryNeverDereferencesNilClient(t *testing.T) {
	_, devPub := newTestDeviceKey(t)

	// First connection drops the Pair request; every reconnect then fails.
	// Previously this overwrote c with nil and panicked on the next c.Request.
	dialCalls := 0
	deps := pairDeps{
		dial: func(deviceID int) (*Client, error) {
			dialCalls++
			if dialCalls == 1 {
				c, _ := fakeLockdownd(t, fakeLockdownHandler(devPub, func(map[string]any) (map[string]any, bool) {
					return nil, false
				}))
				return c, nil
			}
			return nil, io.ErrUnexpectedEOF
		},
		readBUID: func() (string, error) { return "TEST-BUID", nil },
		saveRecord: func(int, string, []byte) error {
			t.Fatal("saveRecord must not be called when pairing never succeeded")
			return nil
		},
		verify: func(int, map[string]any) (bool, string) {
			t.Fatal("verify must not be called when pairing never succeeded")
			return false, ""
		},
		trustWait:  150 * time.Millisecond,
		retryDelay: 10 * time.Millisecond,
	}

	res, err := pairAndExport(context.Background(), 7, deps, nil)
	if err == nil {
		t.Fatal("expected an error when the device stays disconnected")
	}
	if res != nil {
		t.Fatalf("expected nil result, got %#v", res)
	}
	if dialCalls < 2 {
		t.Fatalf("expected reconnect attempts after the dropped connection, got %d dial calls", dialCalls)
	}
	if !strings.Contains(err.Error(), "设备连接已断开") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPairAndExportRequestNeverLeaksPrivateKeys(t *testing.T) {
	_, devPub := newTestDeviceKey(t)
	var seen map[string]any
	c, cleanup := fakeLockdownd(t, fakeLockdownHandler(devPub, func(req map[string]any) (map[string]any, bool) {
		seen, _ = req["PairRecord"].(map[string]any)
		return map[string]any{}, true
	}))
	defer cleanup()

	saved := false
	deps := pairDeps{
		dial:       func(int) (*Client, error) { return c, nil },
		readBUID:   func() (string, error) { return "TEST-BUID", nil },
		saveRecord: func(int, string, []byte) error { saved = true; return nil },
		verify:     func(int, map[string]any) (bool, string) { return true, "ok" },
	}
	res, err := pairAndExport(context.Background(), 7, deps, nil)
	if err != nil {
		t.Fatalf("pairAndExport: %v", err)
	}
	if !saved || !res.VerifiedTLS {
		t.Fatalf("expected verified result and saved record, got saved=%v verified=%v", saved, res.VerifiedTLS)
	}
	for _, key := range []string{"HostPrivateKey", "RootPrivateKey"} {
		if _, ok := seen[key]; ok {
			t.Fatalf("Pair request leaked %s to the device", key)
		}
	}
	for _, key := range []string{"DeviceCertificate", "HostCertificate", "RootCertificate", "HostID", "SystemBUID"} {
		if _, ok := seen[key]; !ok {
			t.Fatalf("Pair request is missing %s", key)
		}
	}
}

func TestPairAndExportSavesRecordWhenVerificationFails(t *testing.T) {
	_, devPub := newTestDeviceKey(t)
	c, cleanup := fakeLockdownd(t, fakeLockdownHandler(devPub, func(map[string]any) (map[string]any, bool) {
		return map[string]any{"EscrowBag": []byte{9, 8, 7}}, true
	}))
	defer cleanup()

	var savedXML []byte
	deps := pairDeps{
		dial:     func(int) (*Client, error) { return c, nil },
		readBUID: func() (string, error) { return "TEST-BUID", nil },
		saveRecord: func(deviceID int, udid string, recordXML []byte) error {
			savedXML = append([]byte(nil), recordXML...)
			return nil
		},
		verify: func(int, map[string]any) (bool, string) { return false, "StartSession 被拒：InvalidHostID" },
	}
	res, err := pairAndExport(context.Background(), 7, deps, nil)
	if err != nil {
		t.Fatalf("pairAndExport should still return the record when only verification fails: %v", err)
	}
	if res.VerifiedTLS {
		t.Fatal("VerifiedTLS must be false")
	}
	if !strings.Contains(res.VerifyDetail, "在线校验未通过") || !strings.Contains(res.VerifyDetail, "InvalidHostID") {
		t.Fatalf("unexpected VerifyDetail: %q", res.VerifyDetail)
	}
	if len(savedXML) == 0 {
		t.Fatal("record was not saved to usbmuxd after a failed verification")
	}
	decoded, err := plist.Decode(savedXML)
	if err != nil {
		t.Fatalf("decode saved record: %v", err)
	}
	rec := decoded.(map[string]any)
	for _, key := range []string{"HostPrivateKey", "RootPrivateKey", "HostCertificate", "RootCertificate", "DeviceCertificate", "HostID", "SystemBUID", "EscrowBag", "UDID"} {
		if _, ok := rec[key]; !ok {
			t.Fatalf("saved record missing %s", key)
		}
	}
	if got := asString(rec["HostID"]); got != res.HostID {
		t.Fatalf("saved HostID %q != result HostID %q", got, res.HostID)
	}
	if res.FileName != "00008110-TESTUDID.mobiledevicepairing" {
		t.Fatalf("unexpected file name: %q", res.FileName)
	}
}

func TestPairAndExportFailsWhenSavingRecordFails(t *testing.T) {
	_, devPub := newTestDeviceKey(t)
	c, cleanup := fakeLockdownd(t, fakeLockdownHandler(devPub, func(map[string]any) (map[string]any, bool) {
		return map[string]any{}, true
	}))
	defer cleanup()

	deps := pairDeps{
		dial:     func(int) (*Client, error) { return c, nil },
		readBUID: func() (string, error) { return "TEST-BUID", nil },
		saveRecord: func(int, string, []byte) error {
			return io.ErrClosedPipe
		},
		verify: func(int, map[string]any) (bool, string) { return true, "ok" },
	}
	res, err := pairAndExport(context.Background(), 7, deps, nil)
	if err == nil || res != nil {
		t.Fatalf("expected error and nil result when SavePairRecord fails, got res=%#v err=%v", res, err)
	}
	if !strings.Contains(err.Error(), "写入本机 usbmuxd 失败") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func makeLegacySHA1Chain(t *testing.T, leafUsages []x509.ExtKeyUsage) (leafDER, rootPEM []byte) {
	t.Helper()
	now := time.Now()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0),
		Subject:               pkix.Name{CommonName: "Legacy Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		SignatureAlgorithm:    x509.SHA1WithRSA,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "iOS Device"},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        leafUsages,
		SignatureAlgorithm: x509.SHA1WithRSA,
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	return leafDER, rootPEM
}

func TestVerifyDeviceCertificateChainAllowsLegacySHA1(t *testing.T) {
	leafDER, rootPEM := makeLegacySHA1Chain(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err := verifyDeviceCertificateChain([][]byte{leafDER}, rootPEM); err != nil {
		t.Fatalf("legacy SHA-1 system pairing chain should verify: %v", err)
	}

	_, otherRootPEM := makeLegacySHA1Chain(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err := verifyDeviceCertificateChain([][]byte{leafDER}, otherRootPEM); err == nil {
		t.Fatal("chain signed by a different root must be rejected")
	}

	clientOnlyDER, clientOnlyRoot := makeLegacySHA1Chain(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err := verifyDeviceCertificateChain([][]byte{clientOnlyDER}, clientOnlyRoot); err == nil {
		t.Fatal("device certificate without serverAuth usage must be rejected")
	}
}

func TestUpgradeTLSVerifiesDeviceCertificateAgainstRoot(t *testing.T) {
	devKey, devPubPEM := newTestDeviceKey(t)
	bundle, err := GeneratePairCertificates(devPubPEM)
	if err != nil {
		t.Fatalf("GeneratePairCertificates: %v", err)
	}
	otherBundle, err := GeneratePairCertificates(devPubPEM)
	if err != nil {
		t.Fatalf("GeneratePairCertificates (other root): %v", err)
	}
	devKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(devKey)})
	serverCert, err := tls.X509KeyPair(bundle.DeviceCertPEM, devKeyPEM)
	if err != nil {
		t.Fatalf("device key pair: %v", err)
	}

	handshake := func(clientRootPEM []byte) (error, bool) {
		clientConn, serverConn := net.Pipe()
		seenClientCert := make(chan bool, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer serverConn.Close()
			srv := tls.Server(serverConn, &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAnyClientCert,
			})
			if err := srv.Handshake(); err != nil {
				seenClientCert <- false
				return
			}
			seenClientCert <- len(srv.ConnectionState().PeerCertificates) > 0
		}()
		c := &Client{conn: clientConn}
		err := c.UpgradeTLS(bundle.HostCertPEM, bundle.HostKeyPEM, clientRootPEM)
		c.Close()
		_ = clientConn.Close()
		<-done
		return err, <-seenClientCert
	}

	if err, seen := handshake(bundle.RootCertPEM); err != nil || !seen {
		t.Fatalf("handshake with matching root should succeed with client cert: err=%v clientCertSeen=%v", err, seen)
	}
	if err, _ := handshake(otherBundle.RootCertPEM); err == nil {
		t.Fatal("handshake with a mismatched root CA must fail")
	}
	if err, _ := handshake(nil); err == nil {
		t.Fatal("handshake without a root CA must fail")
	}
}

func TestGetAndSetWifiSyncEnabled(t *testing.T) {
	enabled := false
	missing := true
	c, cleanup := fakeLockdownd(t, func(req map[string]any) (map[string]any, bool) {
		switch req["Request"] {
		case "GetValue":
			if req["Domain"] != wirelessLockdownDomain || req["Key"] != enableWifiSyncKey {
				return map[string]any{"Error": "InvalidArg"}, true
			}
			if missing {
				return map[string]any{"Error": "MissingValue"}, true
			}
			return map[string]any{"Value": enabled}, true
		case "SetValue":
			if req["Domain"] != wirelessLockdownDomain || req["Key"] != enableWifiSyncKey {
				return map[string]any{"Error": "InvalidArg"}, true
			}
			val, _ := req["Value"].(bool)
			enabled = val
			missing = false
			return map[string]any{}, true
		}
		return map[string]any{"Error": "UnknownRequest"}, true
	})
	defer cleanup()

	got, err := c.GetWifiSyncEnabled()
	if err != nil || got {
		t.Fatalf("MissingValue should report (false, nil), got (%v, %v)", got, err)
	}
	if err := c.SetWifiSyncEnabled(true); err != nil {
		t.Fatalf("SetWifiSyncEnabled(true): %v", err)
	}
	got, err = c.GetWifiSyncEnabled()
	if err != nil || !got {
		t.Fatalf("after enabling expected (true, nil), got (%v, %v)", got, err)
	}
	if err := c.SetWifiSyncEnabled(false); err != nil {
		t.Fatalf("SetWifiSyncEnabled(false): %v", err)
	}
	got, err = c.GetWifiSyncEnabled()
	if err != nil || got {
		t.Fatalf("after disabling expected (false, nil), got (%v, %v)", got, err)
	}
}
