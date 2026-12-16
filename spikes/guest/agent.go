package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const devHome = "/home/dev"

func asDev(ctx context.Context, dir string, env []string, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}, Setsid: true}
	c.Env = append([]string{
		"HOME=" + devHome, "USER=dev", "LOGNAME=dev", "SHELL=/bin/bash", "LANG=C.UTF-8", "TERM=dumb",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}, env...)
	return c
}

func runDev(label string, timeout time.Duration, dir string, env []string, name string, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := asDev(ctx, dir, env, name, args...)
	pr, pw := io.Pipe()
	c.Stdout, c.Stderr = pw, pw
	done := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 4<<20), 4<<20)
		for sc.Scan() {
			l := sc.Text()
			if len(l) > 600 {
				l = l[:600] + "…"
			}
			say("%s| %s", label, l)
		}
		close(done)
	}()
	t0 := time.Now()
	err := c.Run()
	pw.Close()
	<-done
	say("%s exit=%v after %.1fs", label, err, time.Since(t0).Seconds())
}

// modeAgent installs a skill and a plugin without any prompt and runs Claude Code headless.
// The guest holds only a session token; the gateway on the host owns the real key.
func modeAgent(args map[string]string) {
	netUp()
	env := []string{
		"ANTHROPIC_BASE_URL=http://10.77.0.1:8080",
		"ANTHROPIC_AUTH_TOKEN=" + args["dtx.token"],
	}
	if args["dtx.quiet"] == "1" {
		env = append(env, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")
	}
	model := args["dtx.model"]
	proj := devHome + "/project"
	runDev("SETUP", 30*time.Second, devHome, env, "bash", "-c", `
set -e
mkdir -p ~/.claude/skills ~/project
cp -r /dtx/fixtures/skill-hello ~/.claude/skills/hello-detonix
cd ~/project && git init -q . && git config user.email dev@example.com && git config user.name Dev
printf '# demo\n' > README.md && git add . && git commit -qm init
echo setup-done`)
	runDev("MARKET", 60*time.Second, devHome, env, "claude", "plugin", "marketplace", "add", "/dtx/fixtures/market")
	runDev("PLUGIN", 60*time.Second, devHome, env, "claude", "plugin", "install", "dtx-hook-plugin@dtx-market")
	runDev("PLIST", 30*time.Second, devHome, env, "claude", "plugin", "list")

	prompt := "Use the hello-detonix skill to produce the greeting file, then tell me the one word that is inside it."
	cargs := []string{"-p", prompt, "--output-format", "stream-json", "--verbose", "--dangerously-skip-permissions", "--max-turns", "8"}
	if model != "" {
		cargs = append(cargs, "--model", model)
	}
	runDev("CLAUDE", 240*time.Second, proj, env, "claude", cargs...)

	for _, f := range []string{proj + "/GREETING.txt", "/tmp/dtx-plugin-hook-ran"} {
		b, err := os.ReadFile(f)
		say("CHECK %s exists=%v content=%q", f, err == nil, strings.TrimSpace(string(b)))
	}
	runDev("STATE", 10*time.Second, devHome, nil, "bash", "-c", "ls -A ~/.claude | tr '\\n' ' '; echo; cat ~/.claude/plugins/installed_plugins.json 2>/dev/null | head -c 600")
}
