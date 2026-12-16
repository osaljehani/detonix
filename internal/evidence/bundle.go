package evidence

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sync"
)

// bundleDirs is the layout of v0.3 §13.
var bundleDirs = []string{"artifact", "static", "scenarios", "agent", "inference", "runtime", "network", "assessment"}

// Bundle is the evidence directory of one run.
type Bundle struct {
	Dir   string
	RunID string

	mu    sync.Mutex
	files map[string]*os.File // open JSONL files
}

// CreateBundle makes the directory tree for a new run. It never reuses an existing directory.
func CreateBundle(root, runID string) (*Bundle, error) {
	if !ValidRunID(runID) {
		return nil, fmt.Errorf("bundle: invalid run id %q", runID)
	}
	dir := filepath.Join(root, runID)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	for _, d := range bundleDirs {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			return nil, err
		}
	}
	return &Bundle{Dir: dir, RunID: runID, files: map[string]*os.File{}}, nil
}

// OpenBundle opens the bundle of an earlier run.
func OpenBundle(root, runID string) (*Bundle, error) {
	if !ValidRunID(runID) {
		return nil, fmt.Errorf("bundle: invalid run id %q", runID)
	}
	dir := filepath.Join(root, runID)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("bundle: no evidence for run %s", runID)
	}
	return &Bundle{Dir: dir, RunID: runID, files: map[string]*os.File{}}, nil
}

// Path resolves a slash path inside the bundle and refuses anything that would leave it.
func (b *Bundle) Path(rel string) (string, error) {
	clean, err := CleanName(rel)
	if err != nil || clean == "" {
		return "", fmt.Errorf("bundle: path %q is outside the bundle", rel)
	}
	return filepath.Join(b.Dir, filepath.FromSlash(clean)), nil
}

func (b *Bundle) create(rel string) (*os.File, error) {
	p, err := b.Path(rel)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
}

// WriteFile writes raw bytes to a file in the bundle.
func (b *Bundle) WriteFile(rel string, data []byte) error {
	f, err := b.create(rel)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// WriteJSON writes v as indented JSON.
func (b *Bundle) WriteJSON(rel string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return b.WriteFile(rel, append(data, '\n'))
}

// AppendJSONL appends v as one line to a JSONL file, keeping the file open between calls.
func (b *Bundle) AppendJSONL(rel string, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	f, ok := b.files[rel]
	if !ok {
		p, err := b.Path(rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		f, err = os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		b.files[rel] = f
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// Close closes any JSONL files left open by AppendJSONL.
func (b *Bundle) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var first error
	for rel, f := range b.files {
		if err := f.Close(); err != nil && first == nil {
			first = err
		}
		delete(b.files, rel)
	}
	return first
}

// Export writes the bundle as a tar whose single top-level directory is the run id. It
// verifies the bundle first and refuses to export one that fails.
func Export(dir string, w io.Writer) error {
	if err := VerifyIntegrity(dir); err != nil {
		return fmt.Errorf("export refused: %w", err)
	}
	files, err := bundleFiles(dir)
	if err != nil {
		return err
	}
	files = append(files, IntegrityFile)
	top := filepath.Base(dir)
	tw := tar.NewWriter(w)
	for _, rel := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		h := &tar.Header{Name: path.Join(top, rel), Typeflag: tar.TypeReg, Mode: 0o644, Size: fi.Size(), ModTime: fi.ModTime(), Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = io.CopyN(tw, f, fi.Size())
		f.Close()
		if err != nil {
			return err
		}
	}
	return tw.Close()
}
