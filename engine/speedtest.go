package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// A speed test runs on request for one server. It opens a short user-space
// tunnel with the probe key (the same key and certificate every probe uses,
// so nothing new is registered with Proton and the live connection keeps
// its own key), then downloads and uploads for a few seconds through it.
// It costs at most speedDownBytes + speedUpBytes of data and about 15
// seconds.

const (
	speedDownBytes = 25 << 20
	speedUpBytes   = 10 << 20
	speedPhase     = 6 * time.Second
)

// speedBase serves the test data: Cloudflare's public speed test, reached
// through the tunnel, so it sees the VPN server's address only.
var speedBase = "https://speed.cloudflare.com"

// SpeedResult is one server's speed test.
type SpeedResult struct {
	Server    string  `json:"server"`
	LatencyMs float64 `json:"latencyMs,omitempty"`
	DownBps   float64 `json:"downBps,omitempty"`
	UpBps     float64 `json:"upBps,omitempty"`
	Error     string  `json:"error,omitempty"`
}

// SpeedTest measures one server's latency, download and upload speed.
func (e *Engine) SpeedTest(ctx context.Context, server string) (res SpeedResult, err error) {
	res = SpeedResult{Server: server}
	np, ok := e.prober.(*netProber)
	if !ok {
		return res, errors.New("speed tests need the built-in prober")
	}
	if err := e.ensureAccount(ctx); err != nil {
		return res, err
	}
	if err := e.ensureProbeCert(ctx); err != nil {
		return res, err
	}
	logic, err := e.Logicals(ctx, false)
	if err != nil {
		return res, err
	}
	e.mu.Lock()
	maxTier, lk := e.st.MaxTier, e.st.Settings.link()
	e.mu.Unlock()
	cands := candidates(logic, Selection{Mode: ModeManual, Server: server}, lk, maxTier)
	if len(cands) == 0 {
		return res, fmt.Errorf("%s is offline, outside the plan, or has no entry for this protocol", server)
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	e.speedMu.Lock()
	if e.speedCancel != nil {
		e.speedMu.Unlock()
		return res, errors.New("another speed test is running")
	}
	e.speedCancel = cancel
	e.speedMu.Unlock()
	defer func() {
		e.speedMu.Lock()
		e.speedCancel = nil
		e.speedMu.Unlock()
	}()
	defer func() {
		if errors.Is(ctx.Err(), context.Canceled) {
			res = SpeedResult{Server: server, Error: "cancelled"}
		}
	}()
	dial, closeFn, err := np.open(ctx, cands[0])
	if err != nil {
		return res, err
	}
	defer closeFn()
	tr := &http.Transport{DialContext: dial, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 2}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	// Latency: a request for no data, after one to warm the connection.
	for i := 0; i < 2; i++ {
		start := time.Now()
		if err := speedGet(ctx, client, 0, nil); err != nil {
			res.Error = err.Error()
			return res, nil
		}
		res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
	}
	res.DownBps = speedMeasure(ctx, func(ctx context.Context, count func(int)) error {
		return speedGet(ctx, client, speedDownBytes, count)
	})
	res.UpBps = speedMeasure(ctx, func(ctx context.Context, count func(int)) error {
		return speedPost(ctx, client, speedUpBytes, count)
	})
	if res.DownBps == 0 && res.UpBps == 0 {
		res.Error = "no data went through"
	}
	return res, nil
}

// CancelSpeedTest stops the running speed test, if any.
func (e *Engine) CancelSpeedTest() bool {
	e.speedMu.Lock()
	defer e.speedMu.Unlock()
	if e.speedCancel == nil {
		return false
	}
	e.speedCancel()
	return true
}

// speedMeasure runs one transfer for at most speedPhase and returns its
// rate in bytes per second, counted from the first byte.
func speedMeasure(ctx context.Context, run func(context.Context, func(int)) error) float64 {
	ctx, cancel := context.WithTimeout(ctx, speedPhase)
	defer cancel()
	var total int
	var first time.Time
	count := func(n int) {
		if first.IsZero() {
			first = time.Now()
		}
		total += n
	}
	_ = run(ctx, count) // a cut-off at the time limit is expected
	if first.IsZero() || total == 0 {
		return 0
	}
	d := time.Since(first).Seconds()
	if d <= 0 {
		return 0
	}
	return float64(total) / d
}

func speedGet(ctx context.Context, c *http.Client, n int, count func(int)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, speedBase+"/__down?bytes="+strconv.Itoa(n), nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("speed test server answered %d", resp.StatusCode)
	}
	buf := make([]byte, 64<<10)
	for {
		k, err := resp.Body.Read(buf)
		if k > 0 && count != nil {
			count(k)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func speedPost(ctx context.Context, c *http.Client, n int, count func(int)) error {
	body := &countingReader{left: n, count: count}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, speedBase+"/__up", body)
	if err != nil {
		return err
	}
	req.ContentLength = int64(n)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// countingReader yields zero bytes and reports how many were read.
type countingReader struct {
	left  int
	count func(int)
}

func (r *countingReader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.left {
		n = r.left
	}
	clear(p[:n])
	r.left -= n
	if r.count != nil {
		r.count(n)
	}
	return n, nil
}
