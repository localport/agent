package pamservice

import "embed"

//go:embed templates
var templates embed.FS

// template returns the embedded template of family (debian, redhat, suse,
// arch or alpine).
func template(family string) []byte {
	b, err := templates.ReadFile("templates/localport." + family)
	if err != nil {
		panic("pamservice: no embedded template " + family)
	}
	return b
}
