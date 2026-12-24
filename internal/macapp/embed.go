//go:build darwin && embedapp

package macapp

import _ "embed"

//go:embed Localport.app.tar.gz
var archive []byte

// Archive returns the signed Localport.app as a gzip tar archive.
func Archive() []byte { return archive }
