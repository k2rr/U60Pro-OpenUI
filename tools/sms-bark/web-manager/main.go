package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const base = "/data/u60pro/sms-bark"
const timeout = 40 * time.Second

type input struct {
	Action string `json:"action"`
	Public []byte `json:"public,omitempty"`
	Nonce  []byte `json:"nonce,omitempty"`
	Box    []byte `json:"box,omitempty"`
}
type view struct {
	Paired  bool   `json:"paired"`
	Enabled bool   `json:"enabled"`
	Running *bool  `json:"running"`
	PushURL string `json:"push_url"`
}
type secret struct {
	Key     [32]byte
	Expires int64
}
type result struct {
	Code int
	Data any
	Msg  string
}

func ok(data any) result               { return result{200, data, ""} }
func fail(code int, msg string) result { return result{code, nil, msg} }
func writeResult(w io.Writer, r result) {
	fmt.Fprintf(w, "Status: %d %s\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n", r.Code, http.StatusText(r.Code))
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": r.Code == 200, "data": r.Data, "error": r.Msg})
}
func exists(p string) bool { _, e := os.Stat(p); return e == nil }
func command(ctx context.Context, stdin []byte, exe string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, exe, args...)
	c.Stdin = bytes.NewReader(stdin)
	// Never pass incoming bearer credentials to child processes.
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "GOMAXPROCS=1", "GOMEMLIMIT=12MiB", "HOME=/root"}
	return c.Output()
}
func status(ctx context.Context, dir string) view {
	v := view{Enabled: exists(filepath.Join(dir, "enabled"))}
	// Decode only the destination for the authenticated settings view. The
	// persisted AES key has no field in either this projection or the response.
	var destination struct {
		Device string `json:"device_key"`
	}
	if f, err := os.Open(filepath.Join(dir, "config.json")); err == nil {
		err = json.NewDecoder(io.LimitReader(f, 2048)).Decode(&destination)
		f.Close()
		if err == nil && destination.Device != "" {
			v.Paired = true
			v.PushURL = "https://api.day.app/" + url.PathEscape(destination.Device)
		}
	}
	b, e := command(ctx, nil, "/bin/ubus", "-S", "-t", "2", "call", "service", "list", `{"name":"u60-sms-bark"}`)
	var services map[string]struct {
		Instances map[string]struct {
			Running bool `json:"running"`
		} `json:"instances"`
	}
	if e == nil && json.Unmarshal(b, &services) == nil {
		on := false
		for _, i := range services["u60-sms-bark"].Instances {
			on = on || i.Running
		}
		v.Running = &on
	}
	return v
}
func auth(ctx context.Context, bearer string) result {
	val, found := strings.CutPrefix(bearer, "Bearer ")
	if !found || len(val) < 8 || len(val) > 256 || strings.ContainsAny(val, " \r\n\t") {
		return fail(401, "请登录 OpenUI")
	}
	b, e := command(ctx, nil, "/sbin/uci", "-q", "get", "network.lan.ipaddr")
	if e != nil {
		return fail(503, "无法核实设备管理地址")
	}
	ip, e := netip.ParseAddr(strings.TrimSpace(string(b)))
	if e != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return fail(503, "设备管理地址无效")
	}
	addresses, e := net.InterfaceAddrs()
	assigned := false
	for _, a := range addresses {
		if prefix, pe := netip.ParsePrefix(a.String()); pe == nil && prefix.Addr().Unmap() == ip {
			assigned = true
			break
		}
	}
	if e != nil || !assigned {
		return fail(503, "管理地址未绑定到本机")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(ip.String(), "9090")+"/api/memory", nil)
	if e != nil {
		return fail(503, "登录服务不可用")
	}
	req.Header.Set("Authorization", bearer)
	c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := c.Do(req)
	if e != nil {
		return fail(503, "OpenUI 登录服务暂不可用")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return fail(401, "OpenUI 会话已过期，请重新登录")
	}
	var ack struct {
		OK bool `json:"ok"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&ack) != nil || !ack.OK {
		return fail(503, "无法验证 OpenUI 会话")
	}
	return ok(nil)
}
func challenge(dir string) result {
	pub, priv, e := box.GenerateKey(rand.Reader)
	if e != nil {
		return fail(500, "无法准备配对")
	}
	f, e := os.CreateTemp(dir, ".bark-pair-")
	if e != nil {
		return fail(500, "无法准备配对")
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(secret{*priv, time.Now().Add(2 * time.Minute).Unix()})
	ce := f.Close()
	if e != nil || ce != nil || os.Rename(f.Name(), filepath.Join(dir, "web-pair-once")) != nil {
		return fail(500, "无法保存配对请求")
	}
	return ok(map[string]any{"public": pub[:]})
}
func unseal(dir string, in input) ([]byte, error) {
	if len(in.Nonce) != 24 || len(in.Public) != 32 || len(in.Box) <= box.Overhead || len(in.Box) > 1024 {
		return nil, errors.New("invalid envelope")
	}
	b, e := os.ReadFile(filepath.Join(dir, "web-pair-once"))
	var key secret
	if e != nil || json.Unmarshal(b, &key) != nil || key.Expires < time.Now().Unix() {
		return nil, errors.New("expired")
	}
	nonce := [24]byte(in.Nonce)
	pub := [32]byte(in.Public)
	plain, valid := box.Open(nil, in.Box, &nonce, &pub, &key.Key)
	if !valid {
		return nil, errors.New("unable to decrypt")
	}
	return plain, nil
}
func handle(ctx context.Context, env func(string) string, body io.Reader, dir string, authorize func(context.Context, string) result) result {
	method := env("REQUEST_METHOD")
	if method != "GET" && method != "POST" {
		return fail(405, "不支持此方法")
	}
	if env("QUERY_STRING") != "" || env("PATH_INFO") != "" {
		return fail(400, "无效的请求地址")
	}
	if method == "POST" {
		origin, e := url.Parse(env("HTTP_ORIGIN"))
		scheme := "http"
		if env("HTTPS") == "on" {
			scheme = "https"
		}
		if e != nil || origin.Scheme != scheme || origin.Host == "" || !strings.EqualFold(origin.Host, env("HTTP_HOST")) || origin.Path != "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" {
			return fail(403, "需要从当前 OpenUI 页面提交")
		}
	}
	if r := authorize(ctx, env("HTTP_AUTHORIZATION")); r.Code != 200 {
		return r
	}
	if method == "GET" {
		return ok(status(ctx, dir))
	}
	n, e := strconv.Atoi(env("CONTENT_LENGTH"))
	if e != nil || n <= 0 || n > 4096 {
		return fail(413, "无效的请求长度")
	}
	if strings.TrimSpace(strings.Split(env("CONTENT_TYPE"), ";")[0]) != "application/json" {
		return fail(415, "需要 JSON 请求")
	}
	d := json.NewDecoder(io.LimitReader(body, int64(n)))
	d.DisallowUnknownFields()
	var in input
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
		return fail(400, "无效的请求")
	}
	lock, e := os.OpenFile(filepath.Join(dir, "web.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return fail(503, "管理目录不可用")
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return fail(409, "另一项操作进行中，请稍后重试")
	}
	switch in.Action {
	case "prepare", "pair", "pair-start":
		if exists(filepath.Join(dir, "enabled")) {
			return fail(409, "请先关闭转发再变更配对")
		}
		if in.Action == "prepare" {
			return challenge(dir)
		}
		plain, e := unseal(dir, in)
		if e != nil {
			return fail(400, "配对请求已失效，请重试")
		}
		if _, e = command(ctx, plain, filepath.Join(dir, "worker"), "configure"); e != nil {
			return fail(400, "请检查设备 Key 和 32 位加密密钥")
		}
		_ = os.Remove(filepath.Join(dir, "web-pair-once"))
		if in.Action == "pair-start" {
			// Keep the web operation lock from saving the keys through enabling
			// forwarding so a second web client cannot substitute a different pair.
			if _, e := command(ctx, nil, "/bin/sh", filepath.Join(dir, "control.sh"), "enable"); e != nil {
				return result{409, status(ctx, dir), "配对已保存，启动未完成。可沿用当前配对重试。"}
			}
		}
	case "test":
		if !exists(filepath.Join(dir, "config.json")) {
			return fail(409, "请先完成配对")
		}
		if _, e := command(ctx, nil, filepath.Join(dir, "worker"), "test"); e != nil {
			return fail(502, "Bark 没有确认接收测试通知")
		}
	case "enable", "disable":
		if _, e := command(ctx, nil, "/bin/sh", filepath.Join(dir, "control.sh"), in.Action); e != nil {
			return fail(409, "服务状态切换失败，请刷新后重试")
		}
	default:
		return fail(400, "未知操作")
	}
	return ok(status(ctx, dir))
}
func main() {
	syscall.Umask(0077)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	writeResult(os.Stdout, handle(ctx, os.Getenv, os.Stdin, base, auth))
}
