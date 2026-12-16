// Command detonix-netd is the root helper of Detonix. It creates network namespaces that
// lead nowhere and starts jailed Firecracker VMs for one configured user, and does nothing
// else. See internal/netd for the protocol and the validation applied to every request.
//
// It is meant to be started by systemd socket activation (packaging/systemd). It can also
// listen on the socket named in its configuration.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/osaljehani/detonix/internal/netd"
)

func listener(cfg netd.Config) (*net.UnixListener, error) {
	// systemd passes the listening socket as descriptor 3.
	if pid, _ := strconv.Atoi(os.Getenv("LISTEN_PID")); pid == os.Getpid() && os.Getenv("LISTEN_FDS") == "1" {
		l, err := net.FileListener(os.NewFile(3, "systemd-socket"))
		if err != nil {
			return nil, err
		}
		ul, ok := l.(*net.UnixListener)
		if !ok {
			return nil, fmt.Errorf("the socket passed by systemd is not a unix socket")
		}
		return ul, nil
	}
	sock := cfg.Socket
	if sock == "" {
		sock = netd.DefaultSocket
	}
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(sock)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chown(sock, int(cfg.AllowUID), 0); err != nil {
		return nil, err
	}
	return l, os.Chmod(sock, 0o600)
}

// rootOnly refuses a file that anyone but root could have written or replaced: it must
// belong to root and be writable by nobody else.
func rootOnly(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 {
		return fmt.Errorf("%s is not owned by root", path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by users other than root", path)
	}
	return nil
}

func main() {
	cfgPath := flag.String("config", netd.DefaultConfigPath, "configuration file (must be owned by root)")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("detonix-netd: ")
	if os.Geteuid() != 0 {
		log.Fatal("must run as root")
	}
	if err := rootOnly(*cfgPath); err != nil {
		log.Fatal(err)
	}
	cfg, err := netd.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	for _, bin := range []string{cfg.Firecracker, cfg.Jailer} {
		if err := rootOnly(bin); err != nil {
			log.Fatal(err)
		}
	}
	if err := os.MkdirAll(cfg.JailBase, 0o711); err != nil {
		log.Fatal(err)
	}
	l, err := listener(cfg)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("serving uid %d, VMs run as uid %d", cfg.AllowUID, cfg.VMUID)
	srv := &netd.Server{Backend: &netd.Linux{Cfg: cfg}, AllowUID: cfg.AllowUID, Log: log.Printf}
	srv.Sweep()
	log.Fatal(srv.Serve(l))
}
