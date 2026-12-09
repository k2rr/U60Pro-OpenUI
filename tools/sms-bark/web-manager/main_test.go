package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/nacl/box"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func post(t *testing.T, dir string, env map[string]string, in input, authOK bool) result {
	t.Helper()
	b, e := json.Marshal(in)
	if e != nil {
		t.Fatal(e)
	}
	env["CONTENT_LENGTH"] = strconv.Itoa(len(b))
	return handle(context.Background(), func(key string) string { return env[key] }, bytes.NewReader(b), dir, func(context.Context, string) result {
		if !authOK {
			return fail(401, "login")
		}
		return ok(nil)
	})
}
func webEnv() map[string]string {
	return map[string]string{"REQUEST_METHOD": "POST", "HTTP_ORIGIN": "http://192.0.2.1:8080", "HTTP_HOST": "192.0.2.1:8080", "CONTENT_TYPE": "application/json"}
}
func TestAccessAndActionValidation(t *testing.T) {
	dir := t.TempDir()
	env := webEnv()
	if r := post(t, dir, env, input{Action: "enable"}, false); r.Code != 401 {
		t.Fatal(r)
	}
	env["HTTP_ORIGIN"] = "http://example.invalid"
	if r := post(t, dir, env, input{Action: "enable"}, true); r.Code != 403 {
		t.Fatal(r)
	}
	env = webEnv()
	env["CONTENT_TYPE"] = "text/plain"
	if r := post(t, dir, env, input{Action: "test"}, true); r.Code != 415 {
		t.Fatal(r)
	}
	if r := post(t, dir, webEnv(), input{Action: "other"}, true); r.Code != 400 {
		t.Fatal(r)
	}
	if exists(filepath.Join(dir, "enabled")) {
		t.Fatal("unexpected enable")
	}
}
func sealedPair(t *testing.T, dir, action string) (input, []byte) {
	t.Helper()
	r := post(t, dir, webEnv(), input{Action: "prepare"}, true)
	if r.Code != 200 {
		t.Fatal(r)
	}
	peer := [32]byte(r.Data.(map[string]any)["public"].([]byte))
	pub, priv, e := box.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	var nonce [24]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		t.Fatal(e)
	}
	clean := []byte(`{"device_key":"synthetic-device","aes_key":"synthetic-key-for-this-test-only"}`)
	payload := input{Action: action, Public: pub[:], Nonce: nonce[:], Box: box.Seal(nil, clean, &nonce, &peer, priv)}
	return payload, clean
}
func TestEncryptedPairAndReplay(t *testing.T) {
	dir := t.TempDir()
	e := os.WriteFile(filepath.Join(dir, "worker"), []byte("#!/bin/sh\ntest \"$1\" = configure || exit 1\ncat > \"$(dirname \"$0\")/config.json\"\n"), 0700)
	if e != nil {
		t.Fatal(e)
	}
	payload, clean := sealedPair(t, dir, "pair")
	resp := post(t, dir, webEnv(), payload, true)
	if resp.Code != 200 || !resp.Data.(view).Paired || resp.Data.(view).Enabled {
		t.Fatal(resp)
	}
	b, e := os.ReadFile(filepath.Join(dir, "config.json"))
	if e != nil || !bytes.Equal(b, clean) {
		t.Fatal("pairing data")
	}
	encoded, _ := json.Marshal(resp)
	if resp.Data.(view).PushURL != "https://api.day.app/synthetic-device" || strings.Contains(string(encoded), "synthetic-key-for-this-test-only") || strings.Contains(string(encoded), "aes_key") {
		t.Fatal("secret disclosure")
	}
	if again := post(t, dir, webEnv(), payload, true); again.Code != 400 {
		t.Fatal("replay")
	}
}

func TestSaveAndStart(t *testing.T) {
	for _, tc := range []struct {
		name            string
		controlSucceeds bool
	}{{"started", true}, {"saved_after_start_failure", false}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			worker := "#!/bin/sh\ntest \"$1\" = configure || exit 1\ncat > \"$(dirname \"$0\")/config.json\"\n"
			if e := os.WriteFile(filepath.Join(dir, "worker"), []byte(worker), 0700); e != nil {
				t.Fatal(e)
			}
			control := "#!/bin/sh\nset -eu\ncd \"$(dirname \"$0\")\"\ntest \"$1\" = enable\ntest -s config.json\n"
			if tc.controlSucceeds {
				control += "touch enabled\n"
			} else {
				control += "exit 1\n"
			}
			if e := os.WriteFile(filepath.Join(dir, "control.sh"), []byte(control), 0700); e != nil {
				t.Fatal(e)
			}
			payload, want := sealedPair(t, dir, "pair-start")
			r := post(t, dir, webEnv(), payload, true)
			expectedCode := 409
			if tc.controlSucceeds {
				expectedCode = 200
			}
			if r.Code != expectedCode {
				t.Fatal(r)
			}
			v := r.Data.(view)
			if !v.Paired || v.Enabled != tc.controlSucceeds {
				t.Fatal(v)
			}
			b, e := os.ReadFile(filepath.Join(dir, "config.json"))
			if e != nil || !bytes.Equal(b, want) {
				t.Fatal("saved configuration lost")
			}
			if exists(filepath.Join(dir, "web-pair-once")) {
				t.Fatal("used pairing challenge retained")
			}
		})
	}
}
