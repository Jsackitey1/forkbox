package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"169.254.169.254",        // cloud metadata
		"::ffff:169.254.169.254", // IPv4-mapped metadata
		"10.0.0.1",               // RFC1918
		"172.16.0.1",             // RFC1918
		"192.168.1.1",            // RFC1918
		"100.64.0.1",             // CGNAT
		"127.0.0.1",              // loopback
		"::1",                    // IPv6 loopback
		"fe80::1",                // IPv6 link-local
		"fc00::1",                // IPv6 ULA
		"0.0.0.0",                // unspecified
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip, false) {
			t.Errorf("IsBlockedIP(%s, false) = false, want true", s)
		}
	}

	if IsBlockedIP(netip.MustParseAddr("127.0.0.1"), true) {
		t.Error("expected loopback allowed when allowLoopback=true")
	}
	if !IsBlockedIP(netip.MustParseAddr("169.254.169.254"), true) {
		t.Error("metadata IP must stay blocked even when allowLoopback=true")
	}
	for _, pub := range []string{"1.1.1.1", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"} {
		if IsBlockedIP(netip.MustParseAddr(pub), false) {
			t.Errorf("public IP %s unexpectedly blocked", pub)
		}
	}
}

func TestProxyAllowlistCredentialInjectionAndBudget(t *testing.T) {
	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("secret-api-response"))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	p := New(Policy{
		AllowedHosts:  []string{upURL.Hostname(), "169.254.169.254"}, // even if allowlisted, metadata IP must be blocked
		AllowLoopback: true,
		Credentials: []CredentialRule{{
			Host:   upURL.Hostname(),
			Header: "Authorization",
			Value:  "Bearer host-injected-secret",
		}},
		MaxEgressBytes: 40,
	})
	defer p.Close()

	addr, stop, err := p.ServeTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// 1. Unlisted host is blocked.
	resp, err := client.Get("http://evil.example.com/exfil")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("unlisted host status = %d, want 403", resp.StatusCode)
	}

	// 2. Cloud metadata IP is blocked even when listed in AllowedHosts.
	resp, err = client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("metadata IP status = %d, want 403", resp.StatusCode)
	}

	// 3. Allowed host receives host-injected secret, overwriting guest's spoofed header.
	req, _ := http.NewRequest("GET", upstream.URL+"/v1/chat", nil)
	req.Header.Set("Authorization", "Bearer guest-spoofed")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "secret-api-response" {
		t.Fatalf("allowed request failed: status=%d body=%q", resp.StatusCode, body)
	}
	if seenAuth != "Bearer host-injected-secret" {
		t.Errorf("upstream saw Authorization=%q, want host-injected secret", seenAuth)
	}

	// 4. CONNECT tunneling is rejected.
	cReq := httptest.NewRequest(http.MethodConnect, "https://example.com:443", nil)
	cRec := httptest.NewRecorder()
	p.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusForbidden {
		t.Errorf("CONNECT status = %d, want 403", cRec.Code)
	}

	// 5. Egress byte budget enforcement (after two 19-byte responses = 38B, third exceeds 40B limit).
	resp, err = client.Get(upstream.URL + "/2")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	resp, err = client.Get(upstream.URL + "/3")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	resp, err = client.Get(upstream.URL + "/over-budget")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("over-budget status = %d, want 429", resp.StatusCode)
	}

	st := p.Stats()
	if st.RequestsAllowed < 2 || st.RequestsBlocked < 4 || st.BytesReceived == 0 {
		t.Errorf("unexpected proxy stats: %+v", st)
	}
}

func TestProxyServeRawStreamOverPipe(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-vsock-stream:" + r.Header.Get("X-Key")))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	p := New(Policy{
		AllowedHosts:  []string{upURL.Hostname()},
		AllowLoopback: true,
		Credentials: []CredentialRule{{
			Host:   upURL.Hostname(),
			Header: "X-Key",
			Value:  "topsecret",
		}},
	})
	defer p.Close()

	guestConn, hostConn := net.Pipe()
	defer guestConn.Close()
	go p.ServeRawStream(hostConn)

	rawReq := "GET " + upstream.URL + "/ping HTTP/1.1\r\nHost: " + upURL.Host + "\r\nConnection: close\r\n\r\n"
	if _, err := guestConn.Write([]byte(rawReq)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(guestConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "via-vsock-stream:topsecret" {
		t.Fatalf("raw stream proxy response = (%d, %q)", resp.StatusCode, body)
	}
}

func TestParseCredentialFlag(t *testing.T) {
	r, err := ParseCredentialFlag("api.openai.com:Authorization:Bearer sk-123:456")
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "api.openai.com" || r.Header != "Authorization" || r.Value != "Bearer sk-123:456" {
		t.Errorf("unexpected rule: %+v", r)
	}
	for _, bad := range []string{"", "hostonly", "host:hdr", ":Header:Val"} {
		if _, err := ParseCredentialFlag(bad); err == nil {
			t.Errorf("ParseCredentialFlag(%q) succeeded, want error", bad)
		}
	}
	if !matchHostPattern("sub.api.example.com", "*.example.com") {
		t.Error("wildcard match failed")
	}
	if matchHostPattern("example.com", "*.example.com") {
		t.Error("wildcard should not match bare apex")
	}
	if strings.TrimSpace(r.Host) == "" {
		t.Error("empty host")
	}
}
