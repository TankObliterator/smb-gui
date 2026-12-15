package updater

import (
	"os"
	"strings"
	"testing"
)

func TestIsRelevantCodeFile(t *testing.T) {
	relevant := []string{"main.go", "go.mod", "install.sh", "web/app.js", "internal/samba/smbconf.go"}
	for _, p := range relevant {
		if !isRelevantCodeFile(p) {
			t.Errorf("%s should be relevant", p)
		}
	}
	ignored := []string{"main_test.go", "internal/samba/smbconf_test.go", "README.md", "LICENSE", ".gitignore", ".gitattributes"}
	for _, p := range ignored {
		if isRelevantCodeFile(p) {
			t.Errorf("%s should be ignored", p)
		}
	}
}

// Every update-relevant file in the repository must be embedded in the binary,
// otherwise the update check reports a change forever (the bug fixed here).
func TestEmbedListCoversRelevantFiles(t *testing.T) {
	mainSrc, err := os.ReadFile("../../main.go")
	if err != nil {
		t.Skip("main.go not available")
	}
	var embedLine string
	for _, l := range strings.Split(string(mainSrc), "\n") {
		if strings.HasPrefix(l, "//go:embed ") && strings.Contains(l, "main.go") {
			embedLine = strings.TrimPrefix(l, "//go:embed ")
		}
	}
	if embedLine == "" {
		t.Fatal("embedded code FS directive not found in main.go")
	}
	entries, err := os.ReadDir("../..")
	if err != nil {
		t.Fatal(err)
	}
	embedded := map[string]bool{}
	for _, e := range strings.Fields(embedLine) {
		embedded[e] = true
	}
	for _, e := range entries {
		if e.IsDir() || !isRelevantCodeFile(e.Name()) {
			continue
		}
		if !embedded[e.Name()] {
			t.Errorf("top-level file %s is checked by the updater but not embedded in main.go", e.Name())
		}
	}
}
