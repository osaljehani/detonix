package cli

import (
	"errors"
	"fmt"
	"os"
	"os/user"
)

// errNotReady makes setup exit with 1 without a second error line.
var errNotReady = errors.New("this host is not ready to run detonations")

// setup checks everything a run needs and says how to provide what is missing. It changes
// nothing: the one step that needs root is a script the user runs themselves.
func (a *app) setup(args []string) error {
	if err := a.flags("setup").Parse(args); err != nil {
		return err
	}
	ok := true
	check := func(what string, err error, fix string) {
		if err == nil {
			fmt.Fprintf(a.Stdout, "  ok       %s\n", what)
			return
		}
		ok = false
		fmt.Fprintf(a.Stdout, "  MISSING  %s: %v\n           %s\n", what, err, fix)
	}
	fmt.Fprintln(a.Stdout, "Detonix setup check")

	_, err := os.Stat(a.KVM)
	check("KVM ("+a.KVM+")", err, "Detonix needs hardware virtualisation (KVM). Enable it in the firmware, or nested virtualisation on a VM host.")

	_, err = os.Stat(a.kernelPath())
	check("guest kernel", err, "Build it with images/kernel/build.sh; it writes "+a.kernelPath()+".")

	_, err = os.Stat(a.rootfsPath())
	check("guest image", err, "Build it with images/build.sh; it writes "+a.rootfsPath()+".")

	name := "$USER"
	if u, uerr := user.Current(); uerr == nil {
		name = u.Username
	}
	err = errors.New("this build cannot ask the helper what it holds")
	if l, isLister := a.backend().(interface{ List() ([]string, error) }); isLister {
		_, err = l.List()
	}
	check("root helper (detonix-netd)", err, "Install it with: sudo packaging/install-helper.sh "+name)

	_, err = a.readKey()
	check("provider key", err, "Use a dedicated key with a spend cap. The file is "+a.credentialsPath()+".")

	if !ok {
		fmt.Fprintln(a.Stdout, "\nNot ready. Fix the items marked MISSING and run `detonix setup` again.")
		return errNotReady
	}
	fmt.Fprintln(a.Stdout, "\nReady. Try: detonix run <path-or-git-url>")
	return nil
}
