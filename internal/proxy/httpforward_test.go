package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// origin is an HTTP server on loopback that records each request it reads,
// with its body, and answers with respond.
type origin struct {
	addr    string
	mu      sync.Mutex
	reqs    []*http.Request
	bodies  []string
	conns   int
	respond func(w io.Writer, req *http.Request)
}

func startOrigin(t *testing.T, respond func(w io.Writer, req *http.Request)) *origin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	o := &origin{addr: ln.Addr().String(), respond: respond}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				o.mu.Lock()
				o.conns++
				o.mu.Unlock()
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					body, _ := io.ReadAll(req.Body)
					o.mu.Lock()
					o.reqs = append(o.reqs, req)
					o.bodies = append(o.bodies, string(body))
					o.mu.Unlock()
					o.respond(c, req)
					if req.Close {
						return
					}
				}
			}()
		}
	}()
	return o
}

func (o *origin) requests() ([]*http.Request, []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]*http.Request(nil), o.reqs...), append([]string(nil), o.bodies...)
}

func okResponse(body string) func(io.Writer, *http.Request) {
	return func(w io.Writer, _ *http.Request) {
		fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nX-Hop: drop\r\nConnection: X-Hop\r\nProxy-Authenticate: Basic\r\n\r\n%s", len(body), body)
	}
}

func forwardRig(t *testing.T, respond func(io.Writer, *http.Request), edit func(*Config)) (*rig, *origin) {
	t.Helper()
	o := startOrigin(t, respond)
	r := startRig(t, edit)
	r.up.mu.Lock()
	r.up.echo = o.addr
	r.up.mu.Unlock()
	return r, o
}

func readFull(t *testing.T, c net.Conn) *http.Response {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestHTTPForwardGET(t *testing.T) {
	r, o := forwardRig(t, okResponse("hello"), nil)
	c := r.dial(t)
	fmt.Fprintf(c, "GET http://Example.NET/path?q=1 HTTP/1.1\r\nHost: other.example.net\r\nUser-Agent: apt/2.9\r\n"+
		"Proxy-Authorization: %s\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive, X-Secret\r\nX-Secret: s\r\nKeep-Alive: 300\r\nTE: trailers\r\nX-Kept: yes\r\n\r\n",
		basic("se.s1", testPassword))
	resp := readFull(t, c)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hello" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	for _, h := range []string{"Keep-Alive", "X-Hop", "Proxy-Authenticate"} {
		if resp.Header.Get(h) != "" {
			t.Errorf("response header %s passed on", h)
		}
	}
	if !resp.Close {
		t.Error("the response does not close the client's connection")
	}
	expectClosed(t, c, 2*time.Second)

	if call := r.up.lastCall(t); call != (dialCall{"se", "", "Example.NET:80"}) {
		t.Fatalf("%+v", call)
	}
	reqs, _ := o.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	got := reqs[0]
	if got.RequestURI != "/path?q=1" || got.Host != "Example.NET" || got.Header.Get("User-Agent") != "apt/2.9" || got.Header.Get("X-Kept") != "yes" {
		t.Fatalf("request %q host %q headers %v", got.RequestURI, got.Host, got.Header)
	}
	for _, h := range []string{"Proxy-Authorization", "Proxy-Connection", "X-Secret", "Keep-Alive", "Te"} {
		if got.Header.Get(h) != "" {
			t.Errorf("request header %s passed on", h)
		}
	}
	if !got.Close {
		t.Error("the target was not asked to close")
	}
}

func TestHTTPForwardNoUserAgentAdded(t *testing.T) {
	r, o := forwardRig(t, okResponse(""), nil)
	c := r.dial(t)
	fmt.Fprintf(c, "GET http://example.net:8080/ HTTP/1.1\r\nHost: example.net:8080\r\nProxy-Authorization: %s\r\n\r\n", basic("any", testPassword))
	readFull(t, c)
	reqs, _ := o.requests()
	if len(reqs) != 1 || len(reqs[0].Header.Values("User-Agent")) != 0 {
		t.Fatalf("%v", reqs)
	}
	if call := r.up.lastCall(t); call.target != "example.net:8080" {
		t.Fatalf("%+v", call)
	}
}

func TestHTTPForwardBodies(t *testing.T) {
	r, o := forwardRig(t, okResponse("ok"), nil)
	big := strings.Repeat("b", 3*maxHandshakeBytes) // past the handshake's bound
	cases := []struct{ name, request, body string }{
		{"content length", "POST http://example.net/ HTTP/1.1\r\nHost: example.net\r\nContent-Length: " + fmt.Sprint(len(big)) + "\r\n%s\r\n" + big, big},
		{"chunked", "POST http://example.net/ HTTP/1.1\r\nHost: example.net\r\nTransfer-Encoding: chunked\r\n%s\r\n4\r\nbody\r\n0\r\n\r\n", "body"},
		// Both framings: the body is read as chunked and sent on with one
		// framing only, so the target cannot read it another way.
		{"length and chunked", "POST http://example.net/ HTTP/1.1\r\nHost: example.net\r\nContent-Length: 40\r\nTransfer-Encoding: chunked\r\n%s\r\n4\r\nbody\r\n0\r\n\r\n", "body"},
	}
	for i, tc := range cases {
		c := r.dial(t)
		fmt.Fprintf(c, tc.request, "Proxy-Authorization: "+basic("any", testPassword)+"\r\n")
		if resp := readFull(t, c); resp.StatusCode != 200 {
			t.Fatalf("%s: %d", tc.name, resp.StatusCode)
		}
		reqs, bodies := o.requests()
		if len(reqs) != i+1 || bodies[i] != tc.body {
			t.Fatalf("%s: %d requests, body of %d bytes", tc.name, len(reqs), len(bodies[len(bodies)-1]))
		}
		got := reqs[i]
		if got.ContentLength >= 0 && len(got.TransferEncoding) > 0 {
			t.Fatalf("%s: sent with two framings", tc.name)
		}
	}
}

func TestHTTPForwardOneRequestPerConnection(t *testing.T) {
	r, o := forwardRig(t, okResponse("one"), nil)
	c := r.dial(t)
	auth := "Proxy-Authorization: " + basic("any", testPassword) + "\r\n"
	// A second request pipelined behind the first is never sent on.
	io.WriteString(c, "GET http://example.net/a HTTP/1.1\r\nHost: example.net\r\n"+auth+"\r\nGET http://example.org/b HTTP/1.1\r\nHost: example.org\r\n"+auth+"\r\n")
	c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := io.ReadAll(resp.Body); string(body) != "one" {
		t.Fatalf("%q", body)
	}
	if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
		t.Fatalf("after the response: %q %v", rest, err)
	}
	reqs, _ := o.requests()
	if len(reqs) != 1 || reqs[0].RequestURI != "/a" {
		t.Fatalf("%d requests", len(reqs))
	}
}

func TestHTTPForwardExpectContinue(t *testing.T) {
	r, o := forwardRig(t, okResponse("ok"), nil)
	c := r.dial(t)
	fmt.Fprintf(c, "PUT http://example.net/x HTTP/1.1\r\nHost: example.net\r\nContent-Length: 4\r\nExpect: 100-continue\r\nProxy-Authorization: %s\r\n\r\n", basic("any", testPassword))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	blank, _ := br.ReadString('\n')
	if line != "HTTP/1.1 100 Continue\r\n" || blank != "\r\n" {
		t.Fatalf("%q %q", line, blank)
	}
	io.WriteString(c, "data")
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	reqs, bodies := o.requests()
	if len(reqs) != 1 || bodies[0] != "data" || reqs[0].Header.Get("Expect") != "" {
		t.Fatalf("%v %q", reqs, bodies)
	}
}

func TestHTTPForwardInterimAndChunkedResponse(t *testing.T) {
	r, _ := forwardRig(t, func(w io.Writer, _ *http.Request) {
		io.WriteString(w, "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\nHTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nnot\r\n0\r\n\r\n")
	}, nil)
	c := r.dial(t)
	fmt.Fprintf(c, "GET http://example.net/ HTTP/1.1\r\nHost: example.net\r\nProxy-Authorization: %s\r\n\r\n", basic("any", testPassword))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	if line != "HTTP/1.1 103 Early Hints\r\n" {
		t.Fatalf("%q", line)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 404 || string(body) != "not" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestHTTPForwardHEAD(t *testing.T) {
	r, _ := forwardRig(t, func(w io.Writer, _ *http.Request) {
		io.WriteString(w, "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n")
	}, nil)
	c := r.dial(t)
	fmt.Fprintf(c, "HEAD http://example.net/ HTTP/1.1\r\nHost: example.net\r\nProxy-Authorization: %s\r\n\r\n", basic("any", testPassword))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "HEAD"})
	if err != nil || resp.StatusCode != 200 || resp.ContentLength != 1234 {
		t.Fatalf("%v %v", resp, err)
	}
	expectClosed(t, c, 2*time.Second)
}

func TestHTTPForwardTargetNotHTTP(t *testing.T) {
	r, _ := forwardRig(t, func(w io.Writer, _ *http.Request) { io.WriteString(w, "SSH-2.0-x\r\n") }, nil)
	c := r.dial(t)
	fmt.Fprintf(c, "GET http://example.net:22/ HTTP/1.1\r\nHost: example.net\r\nProxy-Authorization: %s\r\n\r\n", basic("any", testPassword))
	if code := httpStatus(t, c); code != 502 {
		t.Fatalf("%d", code)
	}
}

func TestHTTPForwardTunnelNotOK(t *testing.T) {
	r, o := forwardRig(t, okResponse("x"), nil)
	r.tunnel.Store("failed")
	c := r.dial(t)
	fmt.Fprintf(c, "GET http://example.net/ HTTP/1.1\r\nHost: example.net\r\nProxy-Authorization: %s\r\n\r\n", basic("any", testPassword))
	if code := httpStatus(t, c); code != 503 {
		t.Fatalf("%d", code)
	}
	if r.up.callCount() != 0 {
		t.Fatal("the upstream was asked")
	}
	if reqs, _ := o.requests(); len(reqs) != 0 {
		t.Fatal("the target was reached")
	}
}

func TestHTTPForwardIdleTimeout(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	r, _ := forwardRig(t, func(w io.Writer, _ *http.Request) { <-release }, func(c *Config) { c.IdleTimeout = 200 * time.Millisecond })
	c := r.dial(t)
	fmt.Fprintf(c, "GET http://example.net/ HTTP/1.1\r\nHost: example.net\r\nProxy-Authorization: %s\r\n\r\n", basic("any", testPassword))
	expectClosed(t, c, 3*time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for r.srv.idleClosed.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("idle close not counted")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
