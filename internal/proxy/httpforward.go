package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// Plain HTTP forwarding: a request in absolute form ("GET http://host/path
// HTTP/1.1"), as a program with HTTP_PROXY set sends for an http:// URL. It
// takes the same path as CONNECT (authentication, the verdict gate, the
// Upstream and its tunnel-bound connection) and is then sent on in origin
// form, one request per client connection: the proxy asks the target to
// close after its response and closes the client's connection after passing
// it on. Hop-by-hop headers (RFC 9110 section 7.6.1) and the proxy's
// credentials are never passed on, either way. https:// URLs are refused:
// they go through CONNECT.

// hopHeaders are removed from a forwarded request and its response, with
// every header the Connection header names.
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// removeHopHeaders deletes the hop-by-hop headers from h.
func removeHopHeaders(h http.Header) {
	for _, v := range h["Connection"] {
		for _, name := range strings.Split(v, ",") {
			if name = textproto.TrimString(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

// forwardTarget checks a request for forwarding and returns its target,
// "host:port", or the status to refuse it with.
func forwardTarget(req *http.Request) (string, int) {
	u := req.URL
	if u == nil || !u.IsAbs() || u.Opaque != "" {
		// Origin form ("GET / HTTP/1.1"): the proxy is not a web server.
		return "", http.StatusBadRequest
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return "", http.StatusBadRequest
	}
	if u.User != nil || u.Host == "" {
		return "", http.StatusBadRequest
	}
	host, portText := u.Hostname(), u.Port()
	if portText == "" {
		if strings.HasSuffix(u.Host, ":") {
			return "", http.StatusBadRequest
		}
		portText = "80"
	}
	port, err := strconv.Atoi(portText)
	if err != nil || strconv.Itoa(port) != portText || !validTarget(host, port) {
		return "", http.StatusBadRequest
	}
	// Upgrades (WebSocket, h2c) would turn the exchange into a tunnel this
	// path does not run: they go through CONNECT.
	if req.Header.Get("Upgrade") != "" {
		return "", http.StatusBadRequest
	}
	return net.JoinHostPort(host, portText), 0
}

// forward sends the client's request req to up and the response back to the
// client, then ends the exchange. It reports whether the exchange completed;
// a client that went away part way, or a target that answered with
// something not HTTP, is a failure. With idle above zero, both connections
// are closed once nothing has been read either way for that long, and idled
// reports it.
func (c *httpConn) forward(req *http.Request, up net.Conn, idle time.Duration) (ok, idled bool) {
	var watch *idleWatch
	var clientBody io.Reader = req.Body
	var upstream io.Reader = up
	if idle > 0 {
		watch = newIdleWatch(idle, func() {
			c.conn.Close()
			up.Close()
		})
		defer watch.stop()
		clientBody = watch.reader(req.Body)
		upstream = watch.reader(up)
	}

	out := req.Clone(req.Context())
	removeHopHeaders(out.Header)
	out.RequestURI = ""
	if _, ok := out.Header["User-Agent"]; !ok {
		// Request.Write would add Go's own; the target sees what the
		// client sent, and nothing when it sent none.
		out.Header["User-Agent"] = []string{""}
	}
	out.Close = true // "Connection: close": one exchange per connection
	if strings.EqualFold(out.Header.Get("Expect"), "100-continue") {
		// Answered here, so the client sends its body now rather than after
		// its own wait for a 100 the target may never send.
		out.Header.Del("Expect")
		if _, err := io.WriteString(c.conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false, watch != nil && watch.fired()
		}
	}
	out.Body = io.NopCloser(clientBody)
	if req.ContentLength == 0 && len(req.TransferEncoding) == 0 {
		out.Body = nil
	}
	if err := out.Write(up); err != nil {
		// The request did not reach the target whole. Nothing has been
		// written to the client unless it was the 100.
		c.respond(http.StatusBadGateway, "")
		return false, watch != nil && watch.fired()
	}

	br := bufio.NewReader(upstream)
	for {
		resp, err := http.ReadResponse(br, out)
		if err != nil {
			c.respond(http.StatusBadGateway, "")
			return false, watch != nil && watch.fired()
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			// Never asked for (Upgrade is refused), so never passed on.
			resp.Body.Close()
			c.respond(http.StatusBadGateway, "")
			return false, watch != nil && watch.fired()
		}
		removeHopHeaders(resp.Header)
		if resp.StatusCode >= 100 && resp.StatusCode < 200 {
			// An interim response (103 Early Hints): passed on, then the
			// final one is read.
			if err := writeInterim(c.conn, resp); err != nil {
				return false, watch != nil && watch.fired()
			}
			continue
		}
		resp.Close = true
		err = resp.Write(c.conn)
		resp.Body.Close()
		return err == nil, watch != nil && watch.fired()
	}
}

// writeInterim writes a 1xx response: the status line and headers, no body.
func writeInterim(w io.Writer, resp *http.Response) error {
	bw := bufio.NewWriter(w)
	text := resp.Status
	if code := strconv.Itoa(resp.StatusCode); strings.HasPrefix(text, code+" ") {
		text = strings.TrimPrefix(text, code+" ")
	} else {
		text = http.StatusText(resp.StatusCode)
	}
	bw.WriteString("HTTP/1.1 " + strconv.Itoa(resp.StatusCode) + " " + text + "\r\n")
	if err := resp.Header.Write(bw); err != nil {
		return err
	}
	bw.WriteString("\r\n")
	return bw.Flush()
}
