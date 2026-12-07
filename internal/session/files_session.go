package session

import (
	"encoding/json"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/launcher"
)

// FilesSessionRequest tells a files connection's sftp channel how its folder
// is served. It is sent after the file server starts and before the subsystem
// reply (docs/PROTOCOL.md files-session).
const FilesSessionRequest = "files-session@localport.io"

// filesSession is the FilesSessionRequest JSON. Home is relative to the
// served folder, WholeDisk marks a served file system root, and
// FullDiskAccess is set on macOS only.
type filesSession struct {
	Confined       bool   `json:"confined"`
	Home           string `json:"home,omitempty"`
	WholeDisk      bool   `json:"whole_disk,omitempty"`
	FullDiskAccess string `json:"full_disk_access,omitempty"`
}

// filesSessionPayload is the FilesSessionRequest payload for sess: one SSH
// string holding the JSON.
func filesSessionPayload(sess *launcher.Session) []byte {
	b, _ := json.Marshal(filesSession{Confined: sess.Confined, Home: sess.Home, WholeDisk: sess.WholeDisk, FullDiskAccess: sess.FullDiskAccess}) // plain struct, cannot fail
	return ssh.Marshal(struct{ JSON string }{string(b)})
}
