package evidence

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// IntegrityFile is the name of the checksum list at the root of every bundle.
const IntegrityFile = "integrity.sha256"

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// bundleFiles lists every regular file under dir except the integrity file, as slash paths.
func bundleFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == IntegrityFile {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: %w", rel, errNotRegular)
		}
		files = append(files, rel)
		return nil
	})
	sort.Strings(files)
	return files, err
}

// WriteIntegrity records the SHA-256 of every file in the bundle, in sha256sum format.
func WriteIntegrity(dir string) error {
	files, err := bundleFiles(dir)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, rel := range files {
		sum, err := hashFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  %s\n", sum, rel)
	}
	return os.WriteFile(filepath.Join(dir, IntegrityFile), []byte(b.String()), 0o644)
}

// VerifyIntegrity checks a bundle against its integrity file. Modified, missing and added
// files are all failures, and all of them are named in the error.
func VerifyIntegrity(dir string) error {
	f, err := os.Open(filepath.Join(dir, IntegrityFile))
	if err != nil {
		return fmt.Errorf("integrity: %w", err)
	}
	defer f.Close()
	want := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		sum, rel, ok := strings.Cut(sc.Text(), "  ")
		if !ok || len(sum) != 64 {
			return fmt.Errorf("integrity: malformed line %q", sc.Text())
		}
		want[rel] = sum
	}
	if err := sc.Err(); err != nil {
		return err
	}
	files, err := bundleFiles(dir)
	if err != nil {
		return fmt.Errorf("integrity: %w", err)
	}
	var problems []string
	seen := map[string]bool{}
	for _, rel := range files {
		seen[rel] = true
		sum, ok := want[rel]
		if !ok {
			problems = append(problems, "added: "+rel)
			continue
		}
		got, err := hashFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		if got != sum {
			problems = append(problems, "modified: "+rel)
		}
	}
	for rel := range want {
		if !seen[rel] {
			problems = append(problems, "missing: "+rel)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("integrity check failed: %s", strings.Join(problems, "; "))
	}
	return nil
}
