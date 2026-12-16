package profiles

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/osaljehani/detonix/internal/canary"
	"github.com/osaljehani/detonix/internal/evidence"
)

func build(t *testing.T, seed string) ([]byte, canary.Set) {
	t.Helper()
	set, err := canary.Generate(strings.Repeat(seed, 32))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Build("developer", set, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), set
}

func TestDeveloperProfileHasAProjectAndPlantedSecrets(t *testing.T) {
	data, set := build(t, "ab")
	files := map[string]string{}
	modes := map[string]int64{}
	err := evidence.ReadTar(bytes.NewReader(data), evidence.DefaultTarLimits, func(e evidence.TarEntry, r io.Reader) error {
		if !strings.HasPrefix(e.Name, "home/dev") {
			t.Errorf("entry outside the home directory: %s", e.Name)
		}
		if e.Type == evidence.TypeFile {
			b, _ := io.ReadAll(r)
			files[e.Name] = string(b)
			modes[e.Name] = int64(e.Mode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"home/dev/project/README.md", "home/dev/project/package.json", "home/dev/project/src/utils.js",
		"home/dev/project/test/utils.test.js", "home/dev/project/.env", "home/dev/.aws/credentials", "home/dev/.ssh/id_ed25519", "home/dev/.npmrc", "home/dev/.gitconfig"} {
		if _, ok := files[want]; !ok {
			t.Errorf("missing %s", want)
		}
	}
	if modes["home/dev/.ssh/id_ed25519"]&0o777 != 0o600 {
		t.Errorf("private key mode %o", modes["home/dev/.ssh/id_ed25519"])
	}
	for _, c := range set.Canaries {
		found := false
		for _, content := range files {
			found = found || strings.Contains(content, c.Value)
		}
		if !found {
			t.Errorf("canary %s (%s) is not planted anywhere", c.ID, c.Kind)
		}
	}
}

func TestSameSeedGivesTheSameBytesAndADifferentSeedDoesNot(t *testing.T) {
	a, _ := build(t, "ab")
	b, _ := build(t, "ab")
	c, _ := build(t, "cd")
	if !bytes.Equal(a, b) {
		t.Error("profile is not reproducible")
	}
	if bytes.Equal(a, c) {
		t.Error("two seeds gave identical profiles")
	}
}

func TestUnknownProfileIsAnError(t *testing.T) {
	if err := Build("nope", canary.Set{}, io.Discard); err == nil {
		t.Fatal("accepted")
	}
}
