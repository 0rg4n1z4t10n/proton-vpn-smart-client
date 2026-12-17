package tunnel

import (
	"golang.zx2c4.com/wireguard/conn"
)

// newUDPBind returns the standard UDP bind. protect is applied by the system
// tunnel through routes instead (see system_darwin.go), so it is unused here.
func newUDPBind(_ ProtectSocket) conn.Bind { return conn.NewDefaultBind() }
