package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Public test vector: two copies of the hexadecimal alphabet supply 32 ASCII bytes.
var example = config{Device: "SyntheticBarkKey", Key: strings.Repeat("0123456789abcdef", 2)}

func inbox(id, body string) message {
	return message{ID: numberText(id), Tag: "1", Sender: "+001", Body: body, Date: "24,02,29,07,00,00,+32"}
}
func fixture(messages ...message) scanFunc {
	return func(f func(message) error) error {
		for _, m := range messages {
			if e := f(m); e != nil {
				return e
			}
		}
		return nil
	}
}
func decoded(t *testing.T, p envelope) notice {
	t.Helper()
	b, e := aes.NewCipher([]byte(example.Key))
	if e != nil {
		t.Fatal(e)
	}
	g, e := cipher.NewGCM(b)
	if e != nil {
		t.Fatal(e)
	}
	v, e := base64.StdEncoding.DecodeString(p.Ciphertext)
	if e != nil {
		t.Fatal(e)
	}
	data, e := g.Open(nil, []byte(p.IV), v, nil)
	if e != nil {
		t.Fatal(e)
	}
	var n notice
	if e = json.Unmarshal(data, &n); e != nil {
		t.Fatal(e)
	}
	return n
}
func TestBaselineAndDedup(t *testing.T) {
	old := inbox("10", "old")
	fresh := inbox("10", "0031003200330034")
	s, c, e := reconcile(state{}, example, fixture(old), true)
	if e != nil || !c || len(s.Pending) != 0 {
		t.Fatal(s, c, e)
	}
	old.Tag = "0"
	outbound := inbox("14", "out")
	outbound.Tag = "2"
	s, c, e = reconcile(s, example, fixture(fresh, old, fresh, outbound), false)
	if e != nil || !c || len(s.Pending) != 1 {
		t.Fatal(s, c, e)
	}
	if n := decoded(t, s.Pending[0].Envelope); n.Body != "1234" || !strings.Contains(n.Subtitle, "2024-02-29 07:00:00 +08:00") {
		t.Fatal(n)
	}
	b, _ := json.Marshal(s)
	if bytes.Contains(b, []byte("0031003200330034")) || bytes.Contains(b, []byte("+001")) || bytes.Contains(b, []byte("2024-02-29")) {
		t.Fatal("plaintext queued")
	}
	var reboot state
	if e = json.Unmarshal(b, &reboot); e != nil {
		t.Fatal(e)
	}
	reboot.Pending = nil // provider already acknowledged this message
	empty, c, e := reconcile(reboot, example, fixture(), false)
	if e != nil || c {
		t.Fatal(c, e)
	}
	again, c, e := reconcile(empty, example, fixture(old, fresh), false)
	if e != nil || c || len(again.Pending) != 0 {
		t.Fatal(again, c, e)
	}
}
func TestScanFailureDoesNotConsumeMessages(t *testing.T) {
	st := state{Version: 1}
	bad := func(f func(message) error) error { _ = f(inbox("7", "synthetic")); return errors.New("offline") }
	after, changed, e := reconcile(st, example, bad, false)
	if e == nil || changed || len(after.Seen)+len(after.Pending) != 0 {
		t.Fatal(after, changed, e)
	}
}
func TestLimitsAndEncoding(t *testing.T) {
	for in, want := range map[string]string{"4E2DD83DDE00": "中😀", "1234": "1234", "0031003200330034": "1234", "0000": "0000"} {
		if got := decodeText(in, false); got != want {
			t.Errorf("%s -> %q", in, got)
		}
	}
	if decodeText("12345678", true) != "12345678" || decodeText("00420041004E004B", true) != "BANK" {
		t.Fatal("numeric or alphanumeric sender")
	}
	if displayTime("24,02,29,07,00,00") != "2024-02-29 07:00:00" || displayTime("24,13,29,07,00,00,+32") != "24,13,29,07,00,00,+32" {
		t.Fatal("timestamps")
	}
	a, e := seal(example, notice{Title: "Test", Body: strings.Repeat("猫", 5000)})
	if e != nil {
		t.Fatal(e)
	}
	b, e := seal(example, notice{Body: "synthetic"})
	if e != nil {
		t.Fatal(e)
	}
	if a.IV == b.IV || len(a.IV) != 12 || len(a.Ciphertext) > 3100 || !strings.HasSuffix(decoded(t, a).Body, "（完整短信见收件箱）") {
		t.Fatal("size or nonce")
	}
}

func TestBarkNodeReferenceVector(t *testing.T) {
	// Generated with the Node crypto.createCipheriv example in the Bark iOS app.
	p := envelope{IV: "0123456789AB", Ciphertext: "6cgBo1gGVL9ScpwRdRLEVBeD8bmOIUN+k7239HswcFfwJ8l1B/Z1CwL3d0dWcr83Iysgg5vK0txT7wFlwu3p6dGDHvY="}
	if n := decoded(t, p); n.Title != "U60" || n.Body != "合成短信" || n.Group != "test" {
		t.Fatal(n)
	}
}

func TestPartialDeliveryResumeFromDisk(t *testing.T) {
	dir := t.TempDir()
	old, first, second := inbox("5", "synthetic-old"), inbox("6", "synthetic-first"), inbox("7", "synthetic-second")
	baseline, _, e := reconcile(state{}, example, fixture(old), true)
	if e != nil {
		t.Fatal(e)
	}
	if e = persist(dir, "state.json", baseline); e != nil {
		t.Fatal(e)
	}
	var attempts []string
	client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		var payload envelope
		if e := json.NewDecoder(r.Body).Decode(&payload); e != nil {
			t.Fatal(e)
		}
		attempts = append(attempts, decoded(t, payload).Body)
		if len(attempts) == 2 {
			return nil, errors.New("simulated offline transport")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"code":200}`)), Header: make(http.Header)}, nil
	})}
	if e = syncInbox(dir, example, fixture(second, first, old), client); e == nil {
		t.Fatal("expected a temporary error")
	}
	var stored state
	if e = readJSON(dir, "state.json", &stored); e != nil || len(stored.Pending) != 1 || decoded(t, stored.Pending[0].Envelope).Body != "synthetic-second" {
		t.Fatal("only unacknowledged message should remain", e)
	}
	for i := 0; i < 2; i++ {
		if e = syncInbox(dir, example, fixture(second, first, old), client); e != nil {
			t.Fatal(e)
		}
	}
	if strings.Join(attempts, ",") != "synthetic-first,synthetic-second,synthetic-second" {
		t.Fatal(attempts)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestBarkWireFormatAndAcknowledgement(t *testing.T) {
	p, e := seal(example, notice{Title: "synthetic", Body: "example secret"})
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{{200, `{"code":200}`, true}, {200, `{"code":400}`, false}, {200, "invalid", false}, {429, "", false}} {
		client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != pushURL || r.Method != "POST" {
				t.Fatal("wrong API")
			}
			data, _ := io.ReadAll(r.Body)
			if bytes.Contains(data, []byte("example secret")) || bytes.Contains(data, []byte(example.Key)) {
				t.Fatal("plaintext disclosed")
			}
			var v map[string]string
			if json.Unmarshal(data, &v) != nil || v["device_key"] != example.Device || v["iv"] != p.IV || v["ciphertext"] != p.Ciphertext || len(v) != 3 {
				t.Fatal("invalid request")
			}
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
		})}
		if (deliver(example, p, client, pushURL) == nil) != tc.ok {
			t.Fatal(tc)
		}
	}
}
func TestPairingDoesNotActivateOrSend(t *testing.T) {
	dir := t.TempDir()
	if e := persist(dir, "config.json", example); e != nil {
		t.Fatal(e)
	}
	if e := run(dir, "sync"); e != nil {
		t.Fatal(e)
	}
	for _, file := range []string{"state.json", "enabled"} {
		if _, e := os.Stat(filepath.Join(dir, file)); !os.IsNotExist(e) {
			t.Fatal("activation was not requested")
		}
	}
	i, e := os.Stat(filepath.Join(dir, "config.json"))
	if e != nil || i.Mode().Perm() != 0600 {
		t.Fatal("config permissions")
	}
}

func TestKeepStoredAESKeyWhenEditingPushAddress(t *testing.T) {
	dir := t.TempDir()
	addressOnly := `{"device_key":"other-synthetic-device"}`
	if e := savePairing(dir, strings.NewReader(addressOnly)); e == nil {
		t.Fatal("a new pairing needs an AES key")
	}
	if e := persist(dir, "config.json", example); e != nil {
		t.Fatal(e)
	}
	if e := savePairing(dir, strings.NewReader(addressOnly)); e != nil {
		t.Fatal(e)
	}
	var after config
	if e := readJSON(dir, "config.json", &after); e != nil || after.Device != "other-synthetic-device" || after.Key != example.Key {
		t.Fatal("address-only change lost the saved key")
	}
	if e := savePairing(dir, strings.NewReader(`{"device_key":"third-example-device","aes_key":"********"}`)); e == nil {
		t.Fatal("a display placeholder is not a replacement key")
	}
	var unchanged config
	if e := readJSON(dir, "config.json", &unchanged); e != nil || after != unchanged {
		t.Fatal("invalid edit changed the pairing")
	}
	replacement := config{Device: after.Device, Key: strings.Repeat("y", 32)}
	b, _ := json.Marshal(replacement)
	if e := savePairing(dir, bytes.NewReader(b)); e != nil {
		t.Fatal(e)
	}
	if e := readJSON(dir, "config.json", &after); e != nil || after != replacement {
		t.Fatal("explicit key replacement failed")
	}
}
