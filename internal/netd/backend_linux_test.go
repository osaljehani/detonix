package netd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// place runs as root on a path the caller chose. Opening some things has an effect of its own
// (a watchdog device starts counting down, a FIFO releases whoever waits at its other end), so
// whatever is refused must be refused without having been opened.
func TestPlaceRefusesWhatIsNotTheCallersFileWithoutOpeningIt(t *testing.T) {
	src, jail := t.TempDir(), t.TempDir()
	uid := uint32(os.Getuid())

	fifo := filepath.Join(src, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// A FIFO reports an open by an event, whoever opens it and however briefly.
	watch, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(watch)
	if _, err := unix.InotifyAddWatch(watch, fifo, unix.IN_OPEN); err != nil {
		t.Fatal(err)
	}
	if err := place(fifo, uid, jail, "fifo"); err == nil {
		t.Error("a FIFO was accepted")
	}
	if n, err := unix.Read(watch, make([]byte, 4096)); !errors.Is(err, unix.EAGAIN) {
		t.Errorf("the FIFO was opened (read %d bytes of events, err %v)", n, err)
	}

	file := filepath.Join(src, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(src, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for what, p := range map[string]string{"symlink": link, "device": "/dev/null", "directory": src} {
		if err := place(p, uid, jail, what); err == nil {
			t.Errorf("a %s was accepted", what)
		}
	}
	if err := place(file, uid+1, jail, "foreign"); err == nil {
		t.Error("another user's file was accepted")
	}
	if left, _ := os.ReadDir(jail); len(left) != 0 {
		t.Errorf("refused files left something in the jail: %v", left)
	}
}

func TestPlacePutsTheCallersFileInTheJail(t *testing.T) {
	src, jail := t.TempDir(), t.TempDir()
	// World-readable files may be linked, private ones are always copied.
	for name, mode := range map[string]os.FileMode{"shared": 0o644, "private": 0o600} {
		p := filepath.Join(src, name)
		if err := os.WriteFile(p, []byte("content of "+name), mode); err != nil {
			t.Fatal(err)
		}
		if err := place(p, uint32(os.Getuid()), jail, name); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got, err := os.ReadFile(filepath.Join(jail, name)); err != nil || string(got) != "content of "+name {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}
