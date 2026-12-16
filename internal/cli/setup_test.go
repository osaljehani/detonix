package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osaljehani/detonix/internal/fakevm"
)

// helper is a backend that can also be asked what it holds, like the real one.
type helper struct {
	*fakevm.Backend
	err error
}

func (h helper) List() ([]string, error) { return nil, h.err }

func setupWorld(t *testing.T) *world {
	w := newWorld(t)
	kvm := filepath.Join(t.TempDir(), "kvm")
	os.WriteFile(kvm, nil, 0o600)
	w.env.KVM = kvm
	w.env.Backend = helper{Backend: w.backend}
	return w
}

func TestSetupReportsAHostThatIsReady(t *testing.T) {
	w := setupWorld(t)
	code, out, errb := w.invoke("setup")
	if code != 0 || !strings.Contains(out, "Ready") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errb)
	}
	if strings.Contains(out+errb, testKey) {
		t.Fatal("setup printed the key")
	}
	if len(w.backend.Launched) != 0 {
		t.Fatal("setup started a VM")
	}
}

func TestSetupSaysHowToFixEachMissingPiece(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(w *world)
		want   string
	}{
		{"no KVM", func(w *world) { os.Remove(w.env.KVM) }, "KVM"},
		{"no kernel", func(w *world) { os.Remove(filepath.Join(w.env.Home, "kernels", "vmlinux-detonix")) }, "kernel"},
		{"no image", func(w *world) { os.Remove(filepath.Join(w.env.Home, "images", "rootfs.squashfs")) }, "images/build.sh"},
		{"no helper", func(w *world) { w.env.Backend = helper{Backend: w.backend, err: errors.New("connection refused")} }, "packaging/install-helper.sh"},
		{"no key", func(w *world) { os.Remove(filepath.Join(w.env.ConfigDir, "credentials")) }, filepath.Join("config", "credentials")},
		{"key readable by others", func(w *world) { os.Chmod(filepath.Join(w.env.ConfigDir, "credentials"), 0o644) }, "0600"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := setupWorld(t)
			c.break_(w)
			code, out, _ := w.invoke("setup")
			if code != 1 || !strings.Contains(out, c.want) || strings.Contains(out, "Ready") {
				t.Fatalf("exit %d, want mention of %q:\n%s", code, c.want, out)
			}
		})
	}
}
