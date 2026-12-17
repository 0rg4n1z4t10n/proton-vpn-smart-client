package tunnel

import (
	"strconv"
	"strings"
	"time"
)

func handshakeDone(uapi string) bool {
	_, _, last := parseStats(uapi)
	return !last.IsZero()
}

func parseStats(uapi string) (rx, tx uint64, last time.Time) {
	var sec, nsec int64
	for _, line := range strings.Split(uapi, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "rx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			rx += n
		case "tx_bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			tx += n
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec != 0 || nsec != 0 {
		last = time.Unix(sec, nsec)
	}
	return
}
