package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"
)

const home = "/data/u60pro/sms-bark"
const pushURL = "https://api.day.app/push"
const pageSize = 32

type config struct {
	Device string `json:"device_key"`
	Key    string `json:"aes_key"`
}

func (c config) validate() error {
	if len(c.Device) < 8 || len(c.Device) > 128 || strings.IndexFunc(c.Device, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) >= 0 {
		return errors.New("invalid Bark device key")
	}
	if len(c.Key) != 32 || strings.IndexFunc(c.Key, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
		return errors.New("AES256 requires 32 printable ASCII bytes")
	}
	return nil
}

// Called under the same forwarding lock as configure, enable, and sync. An
// omitted AES key reuses the stored key without sending it to the dashboard.
func savePairing(dir string, input io.Reader) error {
	var change struct {
		Device string  `json:"device_key"`
		Key    *string `json:"aes_key"`
	}
	decoder := json.NewDecoder(io.LimitReader(input, 2048))
	if decoder.Decode(&change) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("invalid pairing settings")
	}
	var c config
	if change.Key == nil {
		if err := readJSON(dir, "config.json", &c); err != nil {
			return errors.New("an AES key is required for the first pairing")
		}
	} else {
		c.Key = *change.Key
	}
	c.Device = change.Device
	if err := c.validate(); err != nil {
		return err
	}
	return persist(dir, "config.json", c)
}

// WMS returns either JSON strings or numbers for the same ID and tag fields.
type numberText string

func (n *numberText) UnmarshalJSON(b []byte) error {
	var s string
	if len(b) > 0 && b[0] == '"' {
		if e := json.Unmarshal(b, &s); e != nil {
			return e
		}
	} else {
		s = string(b)
	}
	if _, e := strconv.ParseUint(s, 10, 64); e != nil {
		return errors.New("invalid WMS numeric field")
	}
	*n = numberText(s)
	return nil
}

type message struct {
	ID     numberText `json:"id"`
	Tag    numberText `json:"tag"`
	Sender string     `json:"number"`
	Body   string     `json:"content"`
	Date   string     `json:"date"`
}

func (m message) received() bool { return m.ID != "" && (m.Tag == "0" || m.Tag == "1") }
func (m message) fingerprint(c config) string {
	// Ignore the read flag and storage location. The same record can appear in both stores.
	mac := hmac.New(sha256.New, []byte(c.Key))
	b, _ := json.Marshal([4]string{string(m.ID), m.Sender, m.Date, m.Body})
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}
func decodeText(s string, phone bool) string {
	if s == "" || len(s)%4 != 0 {
		return s
	}
	raw, e := hex.DecodeString(s)
	if e != nil {
		return s
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
	}
	rs := utf16.Decode(units)
	for _, r := range rs {
		if r == unicode.ReplacementChar || unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return s
		}
		if phone && !strings.HasPrefix(s, "00") && !strings.ContainsRune("+0123456789*# -()", r) {
			return s
		}
	}
	// Plain short decimal codes are also syntactically valid hex.
	if !phone && len(s) <= 8 && strings.Trim(s, "0123456789") == "" && !strings.HasPrefix(s, "00") {
		return s
	}
	return string(rs)
}
func displayTime(s string) string {
	p := strings.Split(strings.TrimSpace(s), ",")
	if (len(p) != 6 && len(p) != 7) || len(p[0]) != 2 {
		return s
	}
	var v [6]int
	for i := range v {
		n, e := strconv.Atoi(p[i])
		if e != nil || n < 0 {
			return s
		}
		v[i] = n
	}
	q := 0
	layout := "2006-01-02 15:04:05"
	if len(p) == 7 {
		var e error
		q, e = strconv.Atoi(p[6])
		if e != nil || q < -96 || q > 96 {
			return s
		}
		layout += " -07:00"
	}
	t := time.Date(2000+v[0], time.Month(v[1]), v[2], v[3], v[4], v[5], 0, time.FixedZone("", q*15*60))
	if t.Year() != 2000+v[0] || int(t.Month()) != v[1] || t.Day() != v[2] || t.Hour() != v[3] || t.Minute() != v[4] || t.Second() != v[5] {
		return s
	}
	return t.Format(layout)
}

type notice struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Body     string `json:"body"`
	Group    string `json:"group"`
}
type envelope struct {
	Ciphertext string `json:"ciphertext"`
	IV         string `json:"iv"`
}

func seal(c config, n notice) (envelope, error) {
	block, e := aes.NewCipher([]byte(c.Key))
	if e != nil {
		return envelope{}, e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return envelope{}, e
	}
	// Bark takes the UTF-8 bytes of an IV string. Nine random bytes yield
	// exactly twelve printable nonce bytes (72 random bits per notification).
	var random [9]byte
	if _, e = rand.Read(random[:]); e != nil {
		return envelope{}, e
	}
	iv := base64.RawURLEncoding.EncodeToString(random[:])
	data, e := json.Marshal(n)
	if e != nil {
		return envelope{}, e
	}
	// Leave room in the APNs payload for base64 expansion and server metadata.
	if len(data) > 2200 {
		subtitle := []rune(n.Subtitle)
		if len(subtitle) > 80 {
			n.Subtitle = string(subtitle[:80])
		}
		text := []rune(n.Body)
		lo, hi := 0, len(text)
		for lo < hi {
			mid := (lo + hi + 1) / 2
			n.Body = string(text[:mid]) + "…（完整短信见收件箱）"
			b, _ := json.Marshal(n)
			if len(b) <= 2200 {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		n.Body = string(text[:lo]) + "…（完整短信见收件箱）"
		data, _ = json.Marshal(n)
	}
	value := gcm.Seal(nil, []byte(iv), data, nil)
	return envelope{base64.StdEncoding.EncodeToString(value), iv}, nil
}

type queued struct {
	Fingerprint string   `json:"fingerprint"`
	Envelope    envelope `json:"push"`
}
type state struct {
	Version int      `json:"version"`
	Seen    []string `json:"seen"`
	Pending []queued `json:"pending,omitempty"`
}

type scanFunc func(func(message) error) error

func reconcile(st state, c config, scan scanFunc, baseline bool) (state, bool, error) {
	known := make(map[string]bool, len(st.Seen)+len(st.Pending))
	for _, s := range st.Seen {
		known[s] = true
	}
	for _, q := range st.Pending {
		known[q.Fingerprint] = true
	}
	current := map[string]bool{}
	var additions []queued
	var newIDs []string
	e := scan(func(m message) error {
		if !m.received() {
			return nil
		}
		fp := m.fingerprint(c)
		if current[fp] {
			return nil
		}
		current[fp] = true
		if known[fp] {
			return nil
		}
		newIDs = append(newIDs, fp)
		if baseline {
			return nil
		}
		n := notice{Title: "U60 短信", Subtitle: strings.TrimSpace(decodeText(m.Sender, true) + "  " + displayTime(m.Date)), Body: decodeText(m.Body, false), Group: "U60 短信"}
		v, e := seal(c, n)
		if e != nil {
			return e
		}
		additions = append(additions, queued{fp, v})
		return nil
	})
	if e != nil {
		return st, false, e
	}
	// Keep removed records too. A transiently empty store or reinserting the
	// same SIM must not re-enqueue its old inbox. Bound the no-longer-visible history.
	slices.Reverse(newIDs)
	slices.Reverse(additions)
	seen := append(st.Seen, newIDs...)
	const historyLimit = 4096
	trim := len(seen) - historyLimit
	trimmed := false
	if trim > 0 {
		keep := make([]string, 0, len(seen))
		for _, id := range seen {
			if trim > 0 && !current[id] {
				trim--
				trimmed = true
				continue
			}
			keep = append(keep, id)
		}
		seen = keep
	}
	changed := baseline || len(newIDs) > 0 || trimmed
	st.Version = 1
	st.Seen = seen
	st.Pending = append(st.Pending, additions...)
	return st, changed, nil
}
func wmsPage(store, page int) ([]message, error) {
	query := map[string]any{"mem_store": store, "page": page, "data_per_page": pageSize, "tags": 10, "order_by": "order by id desc"}
	b, _ := json.Marshal(query)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ubus", "-S", "-t", "5", "call", "zwrt_wms", "zte_libwms_get_sms_data", string(b))
	r, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, errors.New("cannot start WMS read")
	}
	const limit = 2 << 20
	data, readErr := io.ReadAll(io.LimitReader(r, limit+1))
	if len(data) > limit {
		cancel()
	}
	if e = cmd.Wait(); e != nil || readErr != nil || len(data) > limit {
		return nil, errors.New("WMS read unavailable")
	}
	var result struct {
		Messages *[]message `json:"messages"`
	}
	if json.Unmarshal(data, &result) != nil || result.Messages == nil {
		return nil, errors.New("invalid WMS response")
	}
	return *result.Messages, nil
}
func scanWMS(visit func(message) error) error {
	for _, store := range []int{1, 0} {
		var previous string
		for page := 0; ; page++ {
			if page >= 256 {
				return errors.New("SMS page limit exceeded")
			}
			messages, e := wmsPage(store, page)
			if e != nil {
				return e
			}
			if len(messages) > 0 {
				first := messages[0]
				signature := string(first.ID) + "|" + first.Date
				if page > 0 && signature == previous {
					return errors.New("WMS pagination did not advance")
				}
				previous = signature
			}
			for _, m := range messages {
				if e := visit(m); e != nil {
					return e
				}
			}
			if len(messages) < pageSize {
				break
			}
		}
	}
	return nil
}
func httpClient() *http.Client {
	return &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{TLSHandshakeTimeout: 6 * time.Second, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func deliver(c config, p envelope, client *http.Client, endpoint string) error {
	req := struct {
		Device string `json:"device_key"`
		envelope
	}{c.Device, p}
	b, e := json.Marshal(req)
	if e != nil {
		return e
	}
	res, e := client.Post(endpoint, "application/json", bytes.NewReader(b))
	if e != nil {
		return errors.New("Bark HTTPS request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("Bark HTTP %d", res.StatusCode)
	}
	var ack struct {
		Code int `json:"code"`
	}
	if e = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&ack); e != nil || ack.Code != 200 {
		return errors.New("Bark did not acknowledge delivery")
	}
	return nil
}
func readJSON(dir, name string, v any) error {
	b, e := os.ReadFile(filepath.Join(dir, name))
	if e != nil {
		return e
	}
	if json.Unmarshal(b, v) != nil {
		return errors.New("unreadable local " + name)
	}
	return nil
}
func persist(dir, name string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".new-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, name)); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func exists(dir, name string) (bool, error) {
	_, e := os.Stat(filepath.Join(dir, name))
	if os.IsNotExist(e) {
		return false, nil
	}
	return e == nil, e
}

// Caller holds the forwarding lock. Commit the encrypted outbox before the
// first network request and checkpoint each acknowledgement separately.
func syncInbox(dir string, c config, scan scanFunc, client *http.Client) error {
	var st state
	if e := readJSON(dir, "state.json", &st); e != nil {
		return e
	}
	if st.Version != 1 {
		return errors.New("unknown forwarding state version")
	}
	next, changed, scanErr := reconcile(st, c, scan, false)
	if scanErr == nil && changed {
		if e := persist(dir, "state.json", next); e != nil {
			return e
		}
		st = next
	}
	for len(st.Pending) > 0 {
		if e := deliver(c, st.Pending[0].Envelope, client, pushURL); e != nil {
			return e
		}
		st.Pending = st.Pending[1:]
		if e := persist(dir, "state.json", st); e != nil {
			return e
		}
	}
	return scanErr
}
func run(dir, mode string) error {
	if mode == "probe" {
		res, e := httpClient().Get("https://api.day.app/ping")
		if e != nil {
			return errors.New("Bark public health request failed")
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("Bark health HTTP %d", res.StatusCode)
		}
		fmt.Println("Bark health HTTP 200")
		return nil
	}
	if mode == "audit" {
		n := 0
		e := scanWMS(func(m message) error {
			if m.received() {
				n++
			}
			return nil
		})
		if e == nil {
			fmt.Printf("Read-only inbox scan OK (%d received rows).\n", n)
		}
		return e
	}
	lock, e := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("another worker is active")
	}
	paired, e := exists(dir, "config.json")
	if e != nil {
		return e
	}
	active, e := exists(dir, "enabled")
	if e != nil {
		return e
	}
	if mode == "status" {
		fmt.Printf("paired=%t enabled=%t\n", paired, active)
		return nil
	}
	if mode == "configure" {
		if active {
			return errors.New("disable forwarding before changing pairing")
		}
		return savePairing(dir, os.Stdin)
	}
	if mode == "disable" {
		if !active {
			return nil
		}
		return os.Remove(filepath.Join(dir, "enabled"))
	}
	if mode == "sync" && !active {
		return nil
	}
	if !paired {
		return errors.New("Bark is not paired")
	}
	var c config
	if e = readJSON(dir, "config.json", &c); e != nil {
		return e
	}
	if e = c.validate(); e != nil {
		return e
	}
	switch mode {
	case "test":
		p, e := seal(c, notice{Title: "U60 配对测试", Body: "这是一条虚构测试消息。", Group: "U60 短信"})
		if e != nil {
			return e
		}
		return deliver(c, p, httpClient(), pushURL)
	case "enable":
		if active {
			return nil
		}
		st, _, e := reconcile(state{}, c, scanWMS, true)
		if e != nil {
			return e
		}
		if e = persist(dir, "state.json", st); e != nil {
			return e
		}
		return persist(dir, "enabled", true)
	case "sync":
		return syncInbox(dir, c, scanWMS, httpClient())
	default:
		return errors.New("unknown command")
	}
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected status, configure, test, enable, disable, sync, audit or probe")
		os.Exit(2)
	}
	syscall.Umask(0077)
	if e := run(home, os.Args[1]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
