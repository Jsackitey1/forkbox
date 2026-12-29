// Package proxy implements the Forkbox Stage 6 host-side HTTP egress
// proxy. Guests have no network interface; outbound HTTP requests cross
// virtio-vsock to this proxy, which enforces a strict host allowlist,
// blocks private/loopback/cloud-metadata IPs (even behind DNS), tracks
// per-sandbox egress bytes, and injects credentials on the host so
// secrets never enter the guest.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultVsockPort is the host AF_VSOCK port guests connect to for egress.
const DefaultVsockPort uint32 = 5001

// CredentialRule injects a host-side header when the request targets Host.
// Credentials live only in host memory and never cross into the guest.
type CredentialRule struct {
	Host   string // exact host or "*.domain.tld" (case-insensitive)
	Header string // e.g. "Authorization" or "X-API-Key"
	Value  string // e.g. "Bearer sk-..."
}

// Policy configures egress filtering, credential injection, and byte budgets.
type Policy struct {
	AllowedHosts   []string // deny-all when empty; supports exact host and "*.example.com"
	Credentials    []CredentialRule
	MaxEgressBytes int64 // 0 = unlimited
	AllowLoopback  bool  // false in production; true only for local loopback tests
	DialTimeout    time.Duration
	RequestTimeout time.Duration
}

// Stats holds atomic per-sandbox proxy accounting.
type Stats struct {
	RequestsAllowed int64 `json:"requests_allowed"`
	RequestsBlocked int64 `json:"requests_blocked"`
	BytesSent       int64 `json:"bytes_sent"`
	BytesReceived   int64 `json:"bytes_received"`
}

// Proxy is a per-sandbox host-side HTTP egress proxy.
type Proxy struct {
	policy    Policy
	transport *http.Transport

	reqsAllowed atomic.Int64
	reqsBlocked atomic.Int64
	bytesSent   atomic.Int64
	bytesRecv   atomic.Int64
}

// New creates a Proxy enforcing policy with SSRF-safe dialing.
func New(policy Policy) *Proxy {
	if policy.DialTimeout <= 0 {
		policy.DialTimeout = 10 * time.Second
	}
	if policy.RequestTimeout <= 0 {
		policy.RequestTimeout = 30 * time.Second
	}
	p := &Proxy{policy: policy}
	dialer := &net.Dialer{Timeout: policy.DialTimeout}
	p.transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return p.safeDialContext(ctx, dialer, network, addr)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: policy.RequestTimeout,
	}
	return p
}

// Stats returns a snapshot of the proxy's traffic counters.
func (p *Proxy) Stats() Stats {
	return Stats{
		RequestsAllowed: p.reqsAllowed.Load(),
		RequestsBlocked: p.reqsBlocked.Load(),
		BytesSent:       p.bytesSent.Load(),
		BytesReceived:   p.bytesRecv.Load(),
	}
}

// Close releases idle upstream connections.
func (p *Proxy) Close() {
	p.transport.CloseIdleConnections()
}

// HostAllowed reports whether host (without port) matches policy.AllowedHosts.
func (p *Proxy) HostAllowed(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, pat := range p.policy.AllowedHosts {
		if matchHostPattern(h, pat) {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return h
}

func matchHostPattern(host, pattern string) bool {
	pat := normalizeHost(pattern)
	if pat == "" {
		return false
	}
	if strings.HasPrefix(pat, "*.") {
		suffix := pat[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == pat
}

// IsBlockedIP returns true if ip is loopback, link-local (including
// cloud metadata 169.254.169.254), private RFC1918/ULA, multicast, or
// unspecified — unless allowLoopback is set for loopback addresses.
func IsBlockedIP(ip netip.Addr, allowLoopback bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() {
		return !allowLoopback
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	// Explicit guard for CGNAT (100.64.0.0/10) often used by internal cloud control planes.
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
	}
	return false
}

func (p *Proxy) safeDialContext(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	if !p.HostAllowed(host) {
		return nil, fmt.Errorf("egress blocked: host %q not in allowlist", host)
	}

	// Resolve DNS on the host and verify every candidate IP before connecting
	// so DNS rebinding cannot reach 169.254.169.254 or private networks.
	if ip, err := netip.ParseAddr(normalizeHost(host)); err == nil {
		if IsBlockedIP(ip, p.policy.AllowLoopback) {
			return nil, fmt.Errorf("egress blocked: forbidden destination IP %s", ip)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("egress resolve %q: %w", host, err)
	}
	var allowed []netip.Addr
	for _, ip := range ips {
		if !IsBlockedIP(ip, p.policy.AllowLoopback) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("egress blocked: %q resolved only to forbidden IPs", host)
	}

	var lastErr error
	for _, ip := range allowed {
		c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// ServeHTTP handles HTTP proxy requests from the guest.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		// Reject raw CONNECT tunneling: credentials must be injected on the host
		// and all egress inspected under policy.
		p.reqsBlocked.Add(1)
		http.Error(w, "egress blocked: CONNECT tunneling is disabled (use HTTP proxy requests)", http.StatusForbidden)
		return
	}

	targetURL := r.URL
	if targetURL.Scheme == "" {
		targetURL.Scheme = "http"
	}
	if targetURL.Host == "" {
		targetURL.Host = r.Host
	}
	if targetURL.Scheme != "http" && targetURL.Scheme != "https" {
		p.reqsBlocked.Add(1)
		http.Error(w, "egress blocked: only http and https schemes are allowed", http.StatusForbidden)
		return
	}

	host := targetURL.Hostname()
	if !p.HostAllowed(host) {
		p.reqsBlocked.Add(1)
		http.Error(w, fmt.Sprintf("egress blocked: host %q is not in allowlist", host), http.StatusForbidden)
		return
	}

	// Enforce egress byte budget before forwarding.
	if p.policy.MaxEgressBytes > 0 && p.bytesSent.Load()+p.bytesRecv.Load() >= p.policy.MaxEgressBytes {
		p.reqsBlocked.Add(1)
		http.Error(w, "egress blocked: sandbox egress byte budget exceeded", http.StatusTooManyRequests)
		return
	}

	var body io.Reader
	if r.Body != nil {
		cr := &countingReader{r: r.Body, counter: &p.bytesSent, limit: p.policy.MaxEgressBytes, totalOther: &p.bytesRecv}
		body = cr
	}

	ctx, cancel := context.WithTimeout(r.Context(), p.policy.RequestTimeout)
	defer cancel()

	outReq, err := http.NewRequestWithContext(ctx, r.Method, targetURL.String(), body)
	if err != nil {
		p.reqsBlocked.Add(1)
		http.Error(w, fmt.Sprintf("bad proxy request: %v", err), http.StatusBadRequest)
		return
	}

	copyHeaders(outReq.Header, r.Header)
	removeHopByHopHeaders(outReq.Header)

	// Host-side credential injection: overwrite any guest-supplied header so
	// secrets stay exclusively on the host.
	normHost := normalizeHost(host)
	for _, rule := range p.policy.Credentials {
		if matchHostPattern(normHost, rule.Host) {
			outReq.Header.Set(rule.Header, rule.Value)
		}
	}

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		p.reqsBlocked.Add(1)
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "egress blocked:") {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer resp.Body.Close()

	p.reqsAllowed.Add(1)
	copyHeaders(w.Header(), resp.Header)
	removeHopByHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)

	n, _ := io.Copy(w, resp.Body)
	p.bytesRecv.Add(n)
}

// ServeRawStream serves HTTP/1.1 proxy requests over a single raw
// bidirectional stream (such as a virtio.VsockConn).
func (p *Proxy) ServeRawStream(rw io.ReadWriteCloser) {
	defer rw.Close()
	br := bufio.NewReader(rw)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		rec := newStreamResponseWriter(rw)
		p.ServeHTTP(rec, req)
		if err := rec.Finish(); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

// ServeUnix starts an HTTP proxy server on a Unix domain socket and
// returns a stop function.
func (p *Proxy) ServeUnix(socketPath string) (func() error, error) {
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("egress proxy listen %s: %w", socketPath, err)
	}
	srv := &http.Server{Handler: p}
	go func() { _ = srv.Serve(ln) }()
	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := srv.Shutdown(ctx)
		_ = os.Remove(socketPath)
		p.Close()
		return err
	}, nil
}

// ServeTCP starts an HTTP proxy server on addr (e.g. "127.0.0.1:0") and
// returns the bound address plus a stop function.
func (p *Proxy) ServeTCP(addr string) (string, func() error, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("egress proxy listen %s: %w", addr, err)
	}
	srv := &http.Server{Handler: p}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := srv.Shutdown(ctx)
		p.Close()
		return err
	}, nil
}

// ParseCredentialFlag parses "host:Header:Value" into a CredentialRule.
func ParseCredentialFlag(spec string) (CredentialRule, error) {
	parts := strings.SplitN(spec, ":", 3)
	if len(parts) != 3 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return CredentialRule{}, fmt.Errorf("invalid credential rule %q (expected host:Header:Value)", spec)
	}
	return CredentialRule{
		Host:   strings.TrimSpace(parts[0]),
		Header: strings.TrimSpace(parts[1]),
		Value:  parts[2],
	}, nil
}

type countingReader struct {
	r          io.Reader
	counter    *atomic.Int64
	totalOther *atomic.Int64
	limit      int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		total := c.counter.Add(int64(n)) + c.totalOther.Load()
		if c.limit > 0 && total > c.limit {
			return n, errors.New("egress blocked: sandbox egress byte budget exceeded")
		}
	}
	return n, err
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func removeHopByHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Proxy-Connection", "TE", "Trailers", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

// streamResponseWriter buffers one HTTP response for writing back over
// a raw io.Writer (e.g., virtio.VsockConn).
type streamResponseWriter struct {
	w      io.Writer
	header http.Header
	code   int
	body   strings.Builder
}

func newStreamResponseWriter(w io.Writer) *streamResponseWriter {
	return &streamResponseWriter{w: w, header: make(http.Header), code: http.StatusOK}
}

func (s *streamResponseWriter) Header() http.Header         { return s.header }
func (s *streamResponseWriter) WriteHeader(code int)        { s.code = code }
func (s *streamResponseWriter) Write(p []byte) (int, error) { return s.body.Write(p) }

func (s *streamResponseWriter) Finish() error {
	payload := s.body.String()
	s.header.Set("Content-Length", fmt.Sprintf("%d", len(payload)))
	resp := &http.Response{
		StatusCode:    s.code,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        s.header,
		Body:          io.NopCloser(strings.NewReader(payload)),
		ContentLength: int64(len(payload)),
	}
	return resp.Write(s.w)
}
