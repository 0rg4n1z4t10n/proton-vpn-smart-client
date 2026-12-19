package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestSpeedTransfers(t *testing.T) {
	var uploaded int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
		case "/__up":
			b, _ := io.Copy(io.Discard, r.Body)
			uploaded = int(b)
		}
	}))
	defer srv.Close()
	old := speedBase
	speedBase = srv.URL
	defer func() { speedBase = old }()

	c := srv.Client()
	ctx := context.Background()
	down := speedMeasure(ctx, func(ctx context.Context, count func(int)) error { return speedGet(ctx, c, 1<<20, count) })
	if down <= 0 {
		t.Fatalf("download rate %v", down)
	}
	up := speedMeasure(ctx, func(ctx context.Context, count func(int)) error { return speedPost(ctx, c, 1<<20, count) })
	if up <= 0 || uploaded != 1<<20 {
		t.Fatalf("upload rate %v, server got %d bytes", up, uploaded)
	}
}
