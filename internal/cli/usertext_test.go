package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// rawTerminalPrint matches a print to the terminal that formats a value with
// %v: an error printed that way shows its whole Error() chain, untyped causes
// and inline codes included, instead of errcode.Render's text (userText).
var rawTerminalPrint = regexp.MustCompile(`Fprint(f|ln)?\(os\.Std(err|out),.*%v`)

// Every error the CLI prints to the terminal goes through userText.
func TestTerminalTextGoesThroughUserText(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if rawTerminalPrint.MatchString(line) {
				t.Errorf("%s:%d prints a value with %%v to the terminal; print errors with userText: %s", name, i+1, strings.TrimSpace(line))
			}
		}
	}
}
