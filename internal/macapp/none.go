//go:build !(darwin && embedapp)

package macapp

// Archive returns nil without the embedapp tag.
func Archive() []byte { return nil }
