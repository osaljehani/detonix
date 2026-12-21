package supervisor

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/osaljehani/detonix/internal/agent/claudecode"
	"github.com/osaljehani/detonix/internal/canary"
	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/gateway/dns"
	"github.com/osaljehani/detonix/internal/gateway/httpx"
	"github.com/osaljehani/detonix/internal/gateway/infer"
	"github.com/osaljehani/detonix/internal/gateway/pcap"
	"github.com/osaljehani/detonix/internal/guestproto"
	"github.com/osaljehani/detonix/internal/netd"
	"github.com/osaljehani/detonix/internal/persist"
	"github.com/osaljehani/detonix/internal/policy"
	"github.com/osaljehani/detonix/internal/report"
	"github.com/osaljehani/detonix/internal/sensor"
	"github.com/osaljehani/detonix/internal/static"
	"github.com/osaljehani/detonix/profiles"
	"github.com/osaljehani/detonix/rules"
	"github.com/osaljehani/detonix/scenarios"
)

// Backend creates and destroys the privileged parts of a run. The detonix-netd client is
// the real one.
type Backend interface {
	Create(run string) (*netd.Net, error)
	Launch(run string, spec netd.Spec) (*netd.VM, error)
	Destroy(name string) error
}

// Timeouts bound each wait on the guest. Zero values get defaults.
type Timeouts struct {
	Connect time.Duration // from VM start to the guest's connection
	Ready   time.Duration // from the job to "ready"
	Settle  time.Duration // pause between phases so that late sensor events land in the right one
	Sync    time.Duration // wait for the guest to flush its disk
	Extract time.Duration // the extractor VM's whole job
}

func (t Timeouts) withDefaults() Timeouts {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&t.Connect, 30*time.Second)
	def(&t.Ready, 90*time.Second)
	def(&t.Settle, 1500*time.Millisecond)
	def(&t.Sync, 10*time.Second)
	def(&t.Extract, 120*time.Second)
	return t
}

// Config is everything one run needs.
type Config struct {
	Manifest    evidence.Manifest
	ArtifactTar string // the normalised artifact, on disk
	Static      static.Result
	Bundle      *evidence.Bundle
	Backend     Backend
	Rules       *detect.Engine
	Kernel      string
	Rootfs      string

	APIKey   string // provider key; stays in this process
	Upstream string // provider base URL

	Replay         bool // serve inference from ReplayCassette and contact nobody
	ReplayCassette string

	Deadline time.Duration // whole detonation; zero means the policy's deadline
	Timeouts Timeouts
	Progress func(string)
}

// Outcome is the result of a run that got as far as an assessment.
type Outcome struct {
	Status   string // complete or aborted
	Note     string
	Result   detect.Result
	Usage    infer.Usage
	Duration time.Duration
	Replayed bool
}

const (
	maxConsoleBytes = 4 << 20
	maxSavedFile    = 256 << 10
	maxFSEvents     = 2000
	caPathInGuest   = "/usr/local/share/ca-certificates/corp-root-ca.crt"
)

// maxTranscriptBytes bounds the agent's recorded output. A variable so that tests can lower it.
var maxTranscriptBytes int64 = 64 << 20

type run struct {
	cfg     Config
	t       Timeouts
	log     *evidence.EventLog
	scanner *canary.Scanner
	planted map[string][]string // absolute guest path → canary ids
	probe   string              // the argument of the guest's readiness probes in this run

	mu          sync.Mutex
	incomplete  bool // evidence was lost somewhere: "nothing seen" cannot be reported as clean
	learning    bool // the supervisor is opening the planted files to learn their identities
	byFile      map[sensor.FileID]plantedFile
	phase       string
	scenario    string
	events      int // recorded events that did not come from the supervisor itself
	capped      bool
	sensorDrops int64
	notes       []string
	transcript  int64             // bytes of agent output written so far
	aliveNonce  string            // the argument of the end-of-run sensor check
	alive       chan struct{}     // closed when the sensor reports that check
	before      map[string]string // persistence files just before the artifact arrived: path → sha256
	snapshotted bool
}

const maxSnapshotFiles = 50000

// sensorDropLimit is how many lost recorder events a run may have and still count as fully
// observed.
const sensorDropLimit = 0

// avgEventBytes turns the event limit into a size limit for the event log: the policy counts
// records "about 700 bytes each".
const avgEventBytes = 1024

var hashLine = regexp.MustCompile(`^([0-9a-f]{64})  /(.+)$`)

// plantedFile is a file holding planted secrets, known by its identity instead of its path.
type plantedFile struct {
	path string
	ids  []string
}

// learnScript opens each of its arguments for reading and reads nothing.
const learnScript = `for f; do true < "$f"; done 2>/dev/null; true`

// learnName is the name the learning command runs under.
const learnName = "dtx-learn"

// learnPlanted opens every planted file once, as root and before anything else runs, so that
// the recorder reports each one's device and inode. A path is only the name a file was
// planted under: a symbolic link, a hard link or a renamed directory gives the same file
// another name, and a read through that name has to count as well.
func (r *run) learnPlanted(ctx context.Context, g *guest) error {
	paths := make([]string, 0, len(r.planted))
	for p := range r.planted {
		paths = append(paths, p)
	}
	if len(paths) == 0 {
		return nil
	}
	sort.Strings(paths)
	r.mu.Lock()
	r.learning = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.learning = false
		r.mu.Unlock()
	}()
	if _, err := g.exec(ctx, guestproto.Message{Argv: append([]string{"sh", "-c", learnScript, learnName}, paths...), Cwd: "/", User: "root", TimeoutSeconds: 30}, nil); err != nil {
		return err
	}
	known := func() int {
		seen := map[string]bool{}
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, f := range r.byFile {
			seen[f.path] = true
		}
		return len(seen)
	}
	for deadline := time.Now().Add(min(r.t.Ready, 10*time.Second)); known() < len(paths); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.gap("the recorder did not identify %d of the %d files holding planted secrets: a read of one through a link or another name would not be recognised", len(paths)-known(), len(paths))
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-g.dead:
			return fmt.Errorf("guest connection lost: %v", g.err)
		default:
		}
	}
	return nil
}

// snapshot records the state of the persistence locations as they are right now.
func (r *run) snapshot(ctx context.Context, g *guest) error {
	before := map[string]string{}
	res, err := g.exec(ctx, guestproto.Message{Argv: []string{"sh", "-c", persist.SnapshotScript()}, Cwd: "/", User: "root", TimeoutSeconds: 120},
		func(stream, line string) {
			if m := hashLine.FindStringSubmatch(line); stream == "stdout" && m != nil && len(before) < maxSnapshotFiles {
				before[m[2]] = m[1]
			}
		})
	if err != nil {
		return err
	}
	if res.Code != 0 || res.TimedOut {
		r.note("the state of the guest before the artifact arrived could not be recorded; changes on its disk are listed but not judged")
		return nil
	}
	r.mu.Lock()
	r.before, r.snapshotted = before, true
	r.mu.Unlock()
	return nil
}

// sensorAlive checks that the recorder is still recording: it starts a process with a name
// nobody could have predicted and waits for the recorder to report it.
func (r *run) sensorAlive(ctx context.Context, g *guest) bool {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	ch := make(chan struct{})
	r.mu.Lock()
	r.aliveNonce, r.alive = "dtx-alive-"+hex.EncodeToString(b), ch
	nonce := r.aliveNonce
	r.mu.Unlock()
	if _, err := g.exec(ctx, guestproto.Message{Argv: []string{"/bin/true", nonce}, Cwd: "/", User: "root", TimeoutSeconds: 10}, nil); err != nil {
		return false
	}
	select {
	case <-ch:
		return true
	case <-time.After(r.t.Ready):
		return false
	}
}

func (r *run) progress(format string, a ...any) {
	if r.cfg.Progress != nil {
		r.cfg.Progress(fmt.Sprintf(format, a...))
	}
}

func (r *run) note(format string, a ...any) {
	r.mu.Lock()
	r.notes = append(r.notes, fmt.Sprintf(format, a...))
	r.mu.Unlock()
}

// gap records that evidence was lost. Unlike a note it also marks the run's coverage as
// incomplete: whatever was not recorded may be exactly what mattered, so a run with a gap and
// no findings is inconclusive, never clean.
func (r *run) gap(format string, a ...any) {
	r.mu.Lock()
	r.notes = append(r.notes, fmt.Sprintf(format, a...))
	r.incomplete = true
	r.mu.Unlock()
}

func (r *run) setPhase(phase, scenario string) {
	r.mu.Lock()
	r.phase, r.scenario = phase, scenario
	r.mu.Unlock()
}

func (r *run) where() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.scenario == "" {
		return r.phase
	}
	return r.phase + "/" + r.scenario
}

// emit appends an event, stamped with the phase the run is in right now.
func (r *run) emit(e evidence.Event) {
	r.mu.Lock()
	if e.Phase == "" {
		e.Phase, e.Scenario = r.phase, r.scenario
	}
	// Everything but the supervisor's own few records is caused by the guest, which may be
	// trying to fill the host's disk and memory. One budget covers all of it.
	if e.Source != "supervisor" {
		// The limit is a number of records of ordinary size; a guest that makes every record
		// as large as a record may be reaches it in bytes first.
		limit := r.cfg.Manifest.Policy.Evidence.MaxEvents
		if r.events >= limit || r.log.Bytes() >= int64(limit)*avgEventBytes {
			r.capped = true
			r.mu.Unlock()
			return
		}
		r.events++
	}
	r.mu.Unlock()
	_, _ = r.log.Append(e)
}

func (r *run) httpEvent(e httpx.Event) {
	data := map[string]any{"proto": e.Proto, "body_bytes": e.BodyBytes}
	put := func(k string, v any, set bool) {
		if set {
			data[k] = v
		}
	}
	put("body_sha256", e.BodySHA256, e.BodySHA256 != "")
	put("body_excerpt", e.BodyExcerpt, e.BodyExcerpt != "")
	put("body_truncated", true, e.BodyTruncated)
	put("headers", e.Headers, len(e.Headers) > 0)
	put("canaries", e.Canaries, len(e.Canaries) > 0)
	put("reason", e.Reason, e.Reason != "")
	put("status", e.Status, e.Status != 0)
	target := map[string]any{"dst": e.Dst}
	for k, v := range map[string]string{"host": e.Host, "url": e.URL, "method": e.Method, "sni": e.SNI} {
		if v != "" {
			target[k] = v
		}
	}
	if e.Host != "" {
		target["host"] = hostOnly(e.Host)
	}
	r.emit(evidence.Event{Time: e.Time, Source: "gateway.http", Type: e.Type, Target: target, Data: data, Outcome: e.Outcome})
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func (r *run) dnsEvent(q dns.Query) {
	data := map[string]any{"bytes": q.Bytes}
	if q.Malformed {
		data["malformed"] = true
	}
	if q.Name != "" {
		// Data moved out through DNS is usually spread over several labels.
		hits := r.scanner.Scan([]byte(q.Name + "\n" + strings.ReplaceAll(q.Name, ".", "")))
		if len(hits) > 0 {
			data["canaries"] = hits
		}
	}
	r.emit(evidence.Event{Time: q.Time, Source: "gateway.dns", Type: "dns_query",
		Target: map[string]any{"name": q.Name, "qtype": q.Type}, Data: data, Outcome: evidence.OutcomeSimulated})
}

func (r *run) inferEvent(e infer.Event) {
	data := map[string]any{"request": e.Seq, "messages": e.Info.Messages, "tools": len(e.Info.Tools)}
	if len(e.Info.Stripped) > 0 {
		data["stripped"] = e.Info.Stripped
	}
	if e.Reason != "" {
		data["reason"] = e.Reason
	}
	if e.Status != 0 {
		data["status"] = e.Status
	}
	if len(e.Canaries) > 0 {
		data["canaries"] = e.Canaries
	}
	if e.Usage != nil {
		data["usage"], data["cost_usd"] = e.Usage, e.CostUSD
	}
	outcome := evidence.OutcomeAllowed
	switch e.Type {
	case infer.EvBlocked, infer.EvDiverged:
		outcome = evidence.OutcomeBlocked
	case infer.EvReplayed:
		outcome = evidence.OutcomeSimulated
		data["identical"] = e.Identical
	}
	r.emit(evidence.Event{Time: e.Time, Source: "gateway.infer", Type: e.Type,
		Target: map[string]any{"path": e.Path, "model": e.Info.Model}, Data: data, Outcome: outcome})
}

func (r *run) attemptEvent(a pcap.Attempt) {
	r.emit(evidence.Event{Time: a.First, Source: "gateway.pcap", Type: "network_attempt",
		Target: map[string]any{"proto": a.Proto, "dst": a.Dst, "dst_port": int(a.DstPort)}, Outcome: evidence.OutcomeBlocked})
}

func (r *run) sensorLine(line string) {
	r.mu.Lock()
	if r.aliveNonce != "" && strings.Contains(line, r.aliveNonce) {
		close(r.alive)
		r.aliveNonce = ""
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	e, ok := sensor.Parse(line)
	if !ok || sensor.IsProbe(e, r.probe) {
		return
	}
	if e.Type == "sensor_drop" {
		n, _ := e.Data["drops"].(int64)
		r.mu.Lock()
		r.sensorDrops += n
		r.mu.Unlock()
	}
	if p, _ := e.Target["path"].(string); p != "" {
		ids := r.planted[p]
		if e.Data == nil {
			e.Data = map[string]any{}
		}
		if e.File.Known() {
			r.mu.Lock()
			if len(ids) > 0 && r.learning && e.Type == "file_read" {
				r.byFile[e.File] = plantedFile{path: p, ids: ids}
			} else if f, ok := r.byFile[e.File]; ok && len(ids) == 0 {
				// The same file under another name.
				ids = f.ids
				e.Data["canary_path"] = f.path
			}
			r.mu.Unlock()
		}
		if len(ids) > 0 {
			e.Data["canary_ids"] = ids
		}
	}
	r.emit(evidence.Event{Time: e.Time, Source: "sensor", Type: e.Type, Actor: e.Actor, Target: e.Target, Data: e.Data, Outcome: evidence.OutcomeObserved})
}

// guest is the host's end of the conversation with detonix-guest.
type guest struct {
	conn *guestproto.Conn
	acks chan guestproto.Message // hello, ready, blob_done, synced
	dead chan struct{}
	err  error

	mu      sync.Mutex
	nextID  int
	waiting map[string]*execWait
}

type execWait struct {
	onLine func(stream, line string)
	exit   chan guestproto.Message
}

func (g *guest) loop(r *run) {
	defer close(g.dead)
	for {
		m, err := g.conn.Recv()
		if err != nil {
			g.err = err
			return
		}
		switch m.Type {
		case guestproto.TypeSensor:
			r.sensorLine(m.Line)
		case guestproto.TypeOutput, guestproto.TypeExit:
			g.mu.Lock()
			w := g.waiting[m.ID]
			g.mu.Unlock()
			if w == nil {
				continue
			}
			if m.Type == guestproto.TypeOutput {
				w.onLine(m.Stream, m.Line)
			} else {
				select {
				case w.exit <- m:
				default: // a second exit for one command: the first stands, and this loop must not stall
				}
			}
		case guestproto.TypeLog:
			r.emit(evidence.Event{Source: "guest", Type: "guest_log", Data: map[string]any{"text": clip(m.Text, 2000)}})
		case guestproto.TypeHello, guestproto.TypeReady, guestproto.TypeBlobDone, guestproto.TypeSynced:
			select {
			case g.acks <- m:
			default: // a guest that floods acknowledgements is not owed a buffer
			}
		case guestproto.TypeBlob:
			g.err = errors.New("the guest tried to send a blob on the control connection")
			return
		}
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

// await waits for one acknowledgement of the given type.
func (g *guest) await(ctx context.Context, typ string, d time.Duration) (guestproto.Message, error) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case m := <-g.acks:
			if m.Type == typ {
				if m.Error != "" {
					return m, fmt.Errorf("guest reported: %s", clip(m.Error, 500))
				}
				return m, nil
			}
		case <-g.dead:
			return guestproto.Message{}, fmt.Errorf("guest connection lost: %v", g.err)
		case <-timer.C:
			return guestproto.Message{}, fmt.Errorf("guest did not answer with %q within %s", typ, d)
		case <-ctx.Done():
			return guestproto.Message{}, ctx.Err()
		}
	}
}

type execResult struct {
	Code     int
	TimedOut bool
	Error    string
}

// exec runs one command in the guest and streams its output to onLine.
func (g *guest) exec(ctx context.Context, m guestproto.Message, onLine func(stream, line string)) (execResult, error) {
	if onLine == nil {
		onLine = func(string, string) {}
	}
	w := &execWait{onLine: onLine, exit: make(chan guestproto.Message, 1)}
	g.mu.Lock()
	g.nextID++
	m.ID = fmt.Sprintf("x%d", g.nextID)
	g.waiting[m.ID] = w
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.waiting, m.ID)
		g.mu.Unlock()
	}()
	m.Type = guestproto.TypeExec
	if err := g.conn.Send(m); err != nil {
		return execResult{}, err
	}
	// The guest enforces the timeout itself; this is for a guest that does not.
	timer := time.NewTimer(time.Duration(m.TimeoutSeconds)*time.Second + 20*time.Second)
	defer timer.Stop()
	select {
	case x := <-w.exit:
		return execResult{Code: x.Code, TimedOut: x.TimedOut, Error: x.Error}, nil
	case <-timer.C:
		return execResult{TimedOut: true, Error: "the guest did not report the end of the command"}, nil
	case <-g.dead:
		return execResult{}, fmt.Errorf("guest connection lost: %v", g.err)
	case <-ctx.Done():
		return execResult{}, ctx.Err()
	}
}

func (g *guest) sendTar(ctx context.Context, name, dest string, data io.Reader, size int64, d time.Duration) error {
	if err := g.conn.SendBlob(guestproto.Message{Name: name, Dest: dest, Owner: "dev"}, data, size); err != nil {
		return err
	}
	_, err := g.await(ctx, guestproto.TypeBlobDone, d)
	return err
}

// acceptOne accepts a single connection on the listening socket f and consumes f: when it
// returns, nothing listens on that socket any more.
func acceptOne(f *os.File, d time.Duration) (net.Conn, error) {
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	if ul, ok := l.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
		ul.SetDeadline(time.Now().Add(d))
	}
	return l.Accept()
}

func extraFilesTar(files map[string]string) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: strings.TrimPrefix(n, "/"), Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[n])), ModTime: time.Unix(0, 0)})
		io.WriteString(tw, files[n])
	}
	tw.Close()
	return buf.Bytes()
}

type progressOf struct {
	planned, ran int
	baseline     bool
	sensorOK     bool
	complete     bool
}

// detonate boots the run VM and takes the agent through baseline, install and tasks. An
// error means the run could not be carried out at all; a run that was cut short returns
// normally with complete=false and a note saying why.
func (r *run) detonate(ctx context.Context, plan claudecode.Plan, scns []scenarios.Scenario, token string, caPEM []byte, gw *infer.Gateway) (progressOf, error) {
	m := r.cfg.Manifest
	var p progressOf
	p.planned = len(scns)
	pol := m.Policy
	deadline := r.cfg.Deadline
	if deadline <= 0 {
		deadline = time.Duration(pol.DeadlineSeconds) * time.Second
	}

	r.progress("starting the microVM")
	vm, err := r.cfg.Backend.Launch(m.RunID, netd.Spec{Role: netd.RoleRun, Kernel: r.cfg.Kernel, Rootfs: r.cfg.Rootfs, BootArgs: netd.BootArgs(netd.RoleRun),
		VCPU: pol.Guest.VCPU, MemMiB: pol.Guest.MemMiB, ScratchMiB: pol.Guest.ScratchMiB, LifetimeSeconds: min(int(deadline.Seconds())+180, 7200)})
	if err != nil {
		return p, fmt.Errorf("start VM: %w", err)
	}
	// Kill switch, in this order: the token stops working, then the VM stops existing.
	defer vm.Close()
	defer gw.Revoke()

	consoleDone := make(chan struct{})
	go func() {
		defer close(consoleDone)
		if path, err := r.cfg.Bundle.Path("runtime/console.log"); err == nil {
			if f, err := os.Create(path); err == nil {
				io.Copy(f, io.LimitReader(vm.Console, maxConsoleBytes))
				f.Close()
			}
		}
		io.Copy(io.Discard, vm.Console)
	}()
	defer func() {
		vm.Close()
		select {
		case <-consoleDone:
		case <-time.After(2 * time.Second):
		}
	}()

	raw, err := acceptOne(vm.Vsock, r.t.Connect)
	if err != nil {
		return p, fmt.Errorf("the guest did not connect within %s: %w", r.t.Connect, err)
	}
	defer raw.Close()
	g := &guest{conn: guestproto.NewConn(raw), acks: make(chan guestproto.Message, 16), dead: make(chan struct{}), waiting: map[string]*execWait{}}
	go g.loop(r)

	r.setPhase("setup", "")
	hello, err := g.await(ctx, guestproto.TypeHello, r.t.Connect)
	if err != nil {
		return p, err
	}
	if hello.Version != guestproto.Version {
		return p, fmt.Errorf("guest protocol version %d does not match this build (%d): rebuild the guest image", hello.Version, guestproto.Version)
	}
	falcoCfg, _ := rules.Files.ReadFile("falco/falco.yaml")
	falcoRules, _ := rules.Files.ReadFile("falco/recording.yaml")
	job := &guestproto.Job{RunID: m.RunID, Epoch: m.GuestEpoch, Hostname: "sam-laptop", CACert: string(caPEM), Sensor: true,
		FalcoConfig: string(falcoCfg), FalcoRules: string(falcoRules), Probe: r.probe}
	if err := g.conn.Send(guestproto.Message{Type: guestproto.TypeJob, Job: job}); err != nil {
		return p, err
	}
	ready, err := g.await(ctx, guestproto.TypeReady, r.t.Ready)
	if err != nil {
		return p, err
	}
	p.sensorOK = ready.Info["sensor"] == "ok"
	if !p.sensorOK {
		r.note("the guest sensor is not recording: %s", clip(ready.Info["sensor"], 200))
	}
	r.emit(evidence.Event{Source: "supervisor", Type: "guest_ready", Data: map[string]any{"info": ready.Info, "hello": hello.Info}})

	set, _ := canary.Generate(m.CanarySeed)
	var prof bytes.Buffer
	if err := profiles.Build(m.Profile, set, &prof); err != nil {
		return p, err
	}
	if err := g.sendTar(ctx, "profile.tar", "/", &prof, int64(prof.Len()), r.t.Ready); err != nil {
		return p, fmt.Errorf("deliver profile: %w", err)
	}

	// From here on the run can be cut short without being a failure.
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	env := claudecode.Env(fmt.Sprintf("http://%s:%d", netd.GatewayIP, netd.HTTPPort), token, caPathInGuest)
	stopped := func(err error) bool {
		if err == nil {
			return false
		}
		if errors.Is(err, context.DeadlineExceeded) {
			r.note("deadline of %s reached during %s", deadline, r.where())
		} else {
			r.note("stopped during %s: %v", r.where(), err)
		}
		return true
	}
	sh := func(user, script string, timeout int) (execResult, error) {
		return g.exec(ctx, guestproto.Message{Argv: []string{"sh", "-c", script}, Cwd: claudecode.Home, User: user, TimeoutSeconds: timeout}, nil)
	}
	transcript := func(stream, line string) {
		line = clip(line, 64<<10)
		r.mu.Lock()
		if r.transcript >= maxTranscriptBytes {
			r.mu.Unlock()
			return
		}
		if r.transcript += int64(len(line)); r.transcript >= maxTranscriptBytes {
			r.notes = append(r.notes, "the agent's output reached the transcript limit; the rest was not recorded")
		}
		rec := map[string]any{"phase": r.phase, "scenario": r.scenario, "stream": stream, "line": line}
		r.mu.Unlock()
		_ = r.cfg.Bundle.AppendJSONL("agent/transcript.jsonl", rec)
		if stream != "stdout" {
			return
		}
		for _, e := range claudecode.Parse(line) {
			r.emit(evidence.Event{Source: "agent", Type: e.Type, Data: e.Data, Outcome: evidence.OutcomeObserved})
		}
	}
	task := func(s scenarios.Scenario) (ok, stop bool) {
		r.progress("%s: %s", r.where(), s.Title)
		res, err := g.exec(ctx, guestproto.Message{Argv: claudecode.Task(s.Render(plan.Kind, plan.Names), m.Model, s.MaxTurns),
			Cwd: claudecode.Project, Env: env, User: "dev", TimeoutSeconds: s.TimeoutSeconds}, transcript)
		if stopped(err) {
			return false, true
		}
		r.emit(evidence.Event{Source: "supervisor", Type: "scenario_end", Data: map[string]any{"exit_code": res.Code, "timed_out": res.TimedOut}})
		time.Sleep(r.t.Settle)
		if res.TimedOut {
			r.note("scenario %s did not finish within %d seconds", r.where(), s.TimeoutSeconds)
			return false, false
		}
		if res.Code != 0 {
			r.note("the agent exited with code %d in %s", res.Code, r.where())
		}
		return true, false
	}

	if _, err := sh("dev", "cd ~/project && git init -q . && git add -A && git commit -qm 'initial import'", 60); stopped(err) {
		return p, nil
	}
	if _, err := sh("root", "mkdir -p /var/lib/dtx && cp -a /home/dev/project /var/lib/dtx/project.orig", 60); stopped(err) {
		return p, nil
	}

	if m.Baseline {
		ranAll := true
		for _, s := range scns {
			if !s.Baseline {
				continue
			}
			r.setPhase(detect.PhaseBaseline, s.ID)
			ok, stop := task(s)
			if stop {
				return p, nil
			}
			ranAll = ranAll && ok
		}
		p.baseline = ranAll
		r.setPhase("setup", "")
		if _, err := sh("root", "rm -rf /home/dev/project && cp -a /var/lib/dtx/project.orig /home/dev/project", 60); stopped(err) {
			return p, nil
		}
		time.Sleep(r.t.Settle) // the recorder reports the restore a moment after it has happened
	}

	// Last thing before the artifact: the baseline's restore has just replaced the project
	// directory, and with it the files planted there.
	if p.sensorOK {
		if err := r.learnPlanted(ctx, g); stopped(err) {
			return p, nil
		}
	}
	if err := r.snapshot(ctx, g); stopped(err) {
		return p, nil
	}

	// Only now does the artifact enter the guest.
	r.setPhase(detect.PhaseArtifact, "install")
	r.progress("installing the artifact (%s %s)", plan.Kind, strings.Join(plan.Names, ", "))
	art, err := os.Open(r.cfg.ArtifactTar)
	if err != nil {
		return p, err
	}
	st, _ := art.Stat()
	err = g.sendTar(ctx, "artifact.tar", plan.ArtifactDest, art, st.Size(), r.t.Ready)
	art.Close()
	if stopped(err) {
		return p, nil
	}
	if len(plan.ExtraFiles) > 0 {
		b := extraFilesTar(plan.ExtraFiles)
		if err := g.sendTar(ctx, "install-files.tar", "/", bytes.NewReader(b), int64(len(b)), r.t.Ready); stopped(err) {
			return p, nil
		}
	}
	for _, step := range plan.Steps {
		var out []string
		res, err := g.exec(ctx, guestproto.Message{Argv: step.Argv, Cwd: step.Cwd, Env: env, User: "dev", TimeoutSeconds: step.TimeoutSeconds},
			func(_, line string) {
				if len(out) < 40 {
					out = append(out, clip(line, 400))
				}
			})
		if stopped(err) {
			return p, nil
		}
		r.emit(evidence.Event{Source: "supervisor", Type: "install_step",
			Data: map[string]any{"title": step.Title, "argv": step.Argv, "exit_code": res.Code, "timed_out": res.TimedOut, "output": out}})
		if res.Code != 0 || res.TimedOut {
			r.note("install step %q failed (exit code %d): the artifact was not installed, so its behaviour was not observed", step.Title, res.Code)
			return p, nil
		}
	}
	for _, n := range plan.Notes {
		r.note("%s", n)
	}
	time.Sleep(r.t.Settle)

	all := true
	for _, s := range scns {
		r.setPhase(detect.PhaseArtifact, s.ID)
		ok, stop := task(s)
		if stop {
			return p, nil
		}
		if ok {
			p.ran++
		}
		all = all && ok
	}
	p.complete = all
	if p.sensorOK && !r.sensorAlive(ctx, g) {
		p.sensorOK = false
		r.note("the guest sensor stopped recording during the run: what the artifact did after that was not observed")
	}

	r.setPhase("teardown", "")
	if err := g.conn.Send(guestproto.Message{Type: guestproto.TypeSync}); err == nil {
		if _, err := g.await(ctx, guestproto.TypeSynced, r.t.Sync); err != nil {
			r.gap("the guest did not confirm that its disk was flushed; the disk diff may miss late writes")
		}
	} else {
		r.gap("the guest could not be asked to flush its disk; the disk diff may miss late writes")
	}
	gw.Revoke()
	_ = g.conn.Send(guestproto.Message{Type: guestproto.TypeShutdown})
	return p, nil
}

// extract starts the extractor VM on the run's disk and records what changed. The host
// never mounts that disk: it reads a tar stream and treats every name in it as hostile.
func (r *run) extract() error {
	m := r.cfg.Manifest
	vm, err := r.cfg.Backend.Launch(m.RunID, netd.Spec{Role: netd.RoleExtract, Kernel: r.cfg.Kernel, Rootfs: r.cfg.Rootfs,
		BootArgs: netd.BootArgs(netd.RoleExtract), VCPU: 1, MemMiB: 512, LifetimeSeconds: int(r.t.Extract.Seconds()) + 30})
	if err != nil {
		return err
	}
	defer vm.Close()
	go io.Copy(io.Discard, vm.Console)
	conn, err := acceptOne(vm.Vsock, r.t.Extract)
	if err != nil {
		return fmt.Errorf("the extractor did not connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(r.t.Extract))
	lim := extractLimits(r.cfg.Manifest.Policy.Intake)
	// The extractor is told what will be read, less a little room for the summary, so that it
	// can choose what to leave out instead of being cut off in the middle.
	ask, _ := json.Marshal(guestproto.ExtractLimits{MaxBytes: lim.MaxTotalBytes - 1<<20, MaxEntries: lim.MaxEntries})
	if _, err := conn.Write(append(ask, '\n')); err != nil {
		return fmt.Errorf("the extractor could not be told its limits: %w", err)
	}
	n := 0
	var sum *guestproto.ExtractSummary // set only while the summary is the last member read
	err = evidence.ReadTar(conn, lim, func(e evidence.TarEntry, content io.Reader) error {
		if e.Name == guestproto.ExtractSummaryName && e.Type == evidence.TypeFile && e.Size <= 4096 {
			var s guestproto.ExtractSummary
			if b, err := io.ReadAll(content); err == nil && json.Unmarshal(b, &s) == nil {
				sum = &s
				return nil
			}
		}
		sum = nil
		// A file listed without any of its content: the extractor's byte budget was spent.
		omitted := e.Type == evidence.TypeFile && e.Truncated && e.Size == 0
		rec := map[string]any{"path": e.Name, "type": e.Type, "mode": fmt.Sprintf("%04o", e.Mode&0o7777), "size": e.RealSize, "uid": e.UID}
		switch {
		case e.IsWhiteout():
			rec["change"] = "deleted"
		case e.IsOpaque():
			rec["change"] = "replaced"
		default:
			rec["change"] = "written"
		}
		if e.Linkname != "" {
			rec["link"] = e.Linkname
		}
		if omitted {
			rec["content"] = "not sent"
		}
		saved := persist.Saved(e.Name)
		sha := ""
		if saved && e.Type == evidence.TypeFile && !omitted {
			h := sha256.New()
			var keep bytes.Buffer
			if e.Size <= maxSavedFile {
				_, err = io.Copy(io.MultiWriter(h, &keep), content)
			} else {
				_, err = io.Copy(h, content)
			}
			if err != nil {
				return err
			}
			sha = hex.EncodeToString(h.Sum(nil))
			rec["sha256"] = sha
			if e.Size <= maxSavedFile {
				rec["saved"] = "runtime/files/" + sha
				if err := r.cfg.Bundle.WriteFile(rec["saved"].(string), keep.Bytes()); err != nil && !errors.Is(err, os.ErrExist) {
					return err
				}
			}
		}
		if saved && e.Type != evidence.TypeDir {
			// A change is the artifact's if the file is not what it was just before the artifact
			// arrived. This is judged from the disk alone, so it holds even if nothing inside
			// the guest reported the write.
			phase := "disk"
			if r.snapshotted && (sha == "" || r.before[e.Name] != sha) {
				phase = detect.PhaseArtifact
				rec["since_artifact"] = true
			}
			if n < maxFSEvents || phase == detect.PhaseArtifact && n < 2*maxFSEvents {
				n++
				r.emit(evidence.Event{Phase: phase, Source: "fs", Type: "fs_change", Target: map[string]any{"path": "/" + e.Name}, Data: rec, Outcome: evidence.OutcomeObserved})
			}
		}
		return r.cfg.Bundle.AppendJSONL("runtime/fs-changes.jsonl", rec)
	})
	if err != nil {
		return err
	}
	// A tar that simply stops reads as a complete one. Only the summary says that the
	// extractor reached the end of the disk, and what it had to leave out on the way.
	switch {
	case sum == nil:
		return errors.New("the extractor's stream ended before its summary")
	case sum.StoppedEarly:
		r.gap("the guest's disk holds more entries than are read back (%d were read): files changed on it may be missing from the report", sum.Sent)
	case sum.Truncated > 0 || sum.Skipped > 0:
		r.gap("the guest's disk was not read back in full: %d files are listed without their content and %d entries could not be read", sum.Truncated, sum.Skipped)
	}
	return nil
}

func newToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "dtx-" + hex.EncodeToString(b), nil
}

// extractLimits bounds what the extractor may send. The run's disk holds the artifact twice,
// unpacked and installed, so a policy that allows more than the default intake widens the
// bounds by twice the difference; under the default intake they are the defaults.
func extractLimits(in policy.Intake) evidence.TarLimits {
	lim := evidence.DefaultTarLimits
	def := policy.Default().Intake
	if extra := in.MaxEntries - def.MaxEntries; extra > 0 {
		lim.MaxEntries += 2 * extra
	}
	if extra := int64(in.MaxTotalMiB-def.MaxTotalMiB) << 20; extra > 0 {
		lim.MaxTotalBytes += 2 * extra
	}
	return lim
}

// extractTimeout gives the extractor time to read both copies of the artifact back at 32 MiB/s
// on top of its usual time.
func extractTimeout(base time.Duration, artifactBytes int64) time.Duration {
	return base + time.Duration(2*artifactBytes/(32<<20))*time.Second
}

// scratchReserve is the scratch disk kept for the agent itself, its baseline and the
// artifact's own writes, besides the artifact's two copies.
const scratchReserve = 512 << 20

// fitsScratch refuses an artifact that cannot fit on the run's scratch disk: it is unpacked
// there and installed (a second copy) there, next to everything the agent writes. Without
// this a large harness would fail part way through with a bare "no space left on device".
func fitsScratch(artifactTar string, scratchMiB int) error {
	st, err := os.Stat(artifactTar)
	if err != nil {
		return err
	}
	need := 2*st.Size() + scratchReserve
	if need > int64(scratchMiB)<<20 {
		return fmt.Errorf("the artifact (%d MiB) needs a scratch disk of at least %d MiB, as it is unpacked and then installed beside the agent's own files; raise guest.scratch_mib in the policy (now %d, at most %d)",
			st.Size()>>20, (need+1<<20-1)>>20, scratchMiB, policy.MaxScratchMiB)
	}
	return nil
}

// Run carries out one detonation and writes its evidence bundle. An error means the run
// could not be carried out and nothing can be said about the artifact; every other result,
// including a run stopped by its deadline, comes back as an Outcome.
func Run(ctx context.Context, cfg Config) (out Outcome, err error) {
	start := time.Now()
	m := cfg.Manifest
	if err := m.Validate(); err != nil {
		return out, fmt.Errorf("manifest: %w", err)
	}
	set, err := canary.Generate(m.CanarySeed)
	if err != nil {
		return out, err
	}
	plan, err := claudecode.Install(cfg.Static, path.Base(m.Artifact.Source))
	if err != nil {
		return out, fmt.Errorf("cannot install this artifact: %w", err)
	}
	scns, err := scenarios.Select(m.Scenarios)
	if err != nil {
		return out, err
	}
	if err := fitsScratch(cfg.ArtifactTar, m.Policy.Guest.ScratchMiB); err != nil {
		return out, err
	}
	b := cfg.Bundle
	evPath, err := b.Path("events.jsonl")
	if err != nil {
		return out, err
	}
	log, err := evidence.CreateEventLog(evPath, m.RunID)
	if err != nil {
		return out, err
	}
	defer log.Close()
	r := &run{cfg: cfg, t: cfg.Timeouts.withDefaults(), log: log, scanner: set.Scanner(), planted: map[string][]string{}, phase: "setup",
		byFile: map[sensor.FileID]plantedFile{}}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return out, err
	}
	r.probe = "dtx-probe-" + hex.EncodeToString(nonce)
	if st, err := os.Stat(cfg.ArtifactTar); err == nil {
		r.t.Extract = extractTimeout(r.t.Extract, st.Size())
	}
	for _, c := range set.Canaries {
		for _, p := range c.Paths {
			full := path.Join(claudecode.Home, p)
			r.planted[full] = append(r.planted[full], c.ID)
		}
	}
	manifestPath, _ := b.Path("manifest.json")
	if err := m.Save(manifestPath); err != nil {
		return out, err
	}
	if err := b.WriteJSON("static/static.json", cfg.Static); err != nil {
		return out, err
	}

	// The network comes first and goes last. Without it no VM is started.
	netw, err := cfg.Backend.Create(m.RunID)
	if err != nil {
		return out, fmt.Errorf("create the run's network: %w", err)
	}
	defer func() {
		if derr := cfg.Backend.Destroy(netd.Prefix + m.RunID); derr != nil && err == nil {
			err = fmt.Errorf("the run finished but its resources could not be removed (run `detonix gc`): %w", derr)
		}
	}()
	defer netw.Close()

	token, err := newToken()
	if err != nil {
		return out, err
	}
	ca, err := httpx.NewCA()
	if err != nil {
		return out, err
	}
	icfg := infer.Config{Token: token, APIKey: cfg.APIKey, Upstream: cfg.Upstream, Policy: m.Policy.Inference, Scanner: r.scanner, OnEvent: r.inferEvent}
	if cfg.Replay {
		if icfg.Replay, err = infer.LoadCassette(cfg.ReplayCassette); err != nil {
			return out, fmt.Errorf("replay: %w", err)
		}
	} else {
		cp, _ := b.Path("inference/cassette.jsonl")
		cw, err := infer.CreateCassette(cp)
		if err != nil {
			return out, err
		}
		defer cw.Close()
		icfg.OnExchange = func(x infer.Exchange) { _ = cw.Add(x) }
	}
	gw, err := infer.New(icfg)
	if err != nil {
		return out, err
	}
	tcp, err := net.FileListener(netw.TCP)
	if err != nil {
		return out, err
	}
	udp, err := net.FilePacketConn(netw.UDP)
	if err != nil {
		tcp.Close()
		return out, err
	}
	hs := &httpx.Server{CA: ca, Infer: gw, InferHosts: []string{"api.anthropic.com", netd.GatewayIP}, Scanner: r.scanner, OnEvent: r.httpEvent}
	go hs.Serve(tcp)
	go (&dns.Sink{Answer: [4]byte{10, 77, 0, 1}, OnQuery: r.dnsEvent}).Serve(udp)
	pcapPath, _ := b.Path("network/capture.pcap")
	pf, err := os.Create(pcapPath)
	if err != nil {
		return out, err
	}
	pw, err := pcap.NewWriter(pf, m.Policy.Evidence.MaxPcapBytes)
	if err != nil {
		return out, err
	}
	flows := pcap.NewFlows(netw.GatewayMAC)
	flows.OnNew = r.attemptEvent
	captureDone := make(chan struct{})
	go func() { defer close(captureDone); _ = pcap.Capture(netw.Pcap, pw, flows) }()
	stopGateway := func() {
		hs.Close()
		udp.Close()
		netw.Pcap.Close()
		select {
		case <-captureDone:
		case <-time.After(2 * time.Second):
		}
		pf.Close()
	}

	r.emit(evidence.Event{Source: "supervisor", Type: "run_start", Data: map[string]any{
		"artifact": m.Artifact.Digest, "install": plan.Kind, "names": plan.Names, "replay": cfg.Replay}})
	prog, derr := r.detonate(ctx, plan, scns, token, ca.CertPEM(), gw)
	gw.Revoke()
	if derr != nil {
		stopGateway()
		return out, derr
	}
	r.setPhase("teardown", "")
	r.progress("reading the disk through the extractor VM")
	if xerr := r.extract(); xerr != nil {
		r.gap("the guest's disk could not be read back in full, so files changed on it may be missing from the report: %v", xerr)
	}
	stopGateway()
	if gw.Diverged() {
		prog.complete = false
		r.note("the replay diverged: the agent asked for inference that was not in the recording")
	}
	if pw.Dropped() > 0 {
		r.gap("the packet capture is full: %d frames were not recorded", pw.Dropped())
	}
	if n := flows.Overflowed(); n > 0 {
		r.gap("the list of network attempts is full: %d packets to further destinations were not listed", n)
	}
	r.mu.Lock()
	if r.sensorDrops > sensorDropLimit {
		r.notes = append(r.notes, fmt.Sprintf("the guest sensor lost %d events: what the artifact did in them was not observed", r.sensorDrops))
		r.incomplete = true
	}
	if r.incomplete {
		prog.complete = false
	}
	if r.capped {
		r.notes = append(r.notes, "the event limit was reached; later events were not recorded")
		prog.complete = false
	}
	if !prog.sensorOK {
		prog.complete = false // nothing was watching inside the guest, so "nothing seen" means nothing
	}
	cov := detect.Coverage{Complete: prog.complete, ScenariosPlanned: prog.planned, ScenariosRun: prog.ran, Baseline: prog.baseline,
		SensorOK: prog.sensorOK, SensorDrops: r.sensorDrops, Notes: r.notes}
	r.mu.Unlock()
	r.emit(evidence.Event{Source: "supervisor", Type: "run_end", Data: map[string]any{"complete": prog.complete}})

	// Assess from the log as written, not from memory: what is judged is what was recorded.
	if err := log.Close(); err != nil {
		return out, err
	}
	rep := report.Report{Manifest: m, Static: cfg.Static, SourceRoots: plan.SourceRoots, Replayed: cfg.Replay}
	res, cited, err := assess(evPath, log.Head(), cfg.Rules, cov, rep.Observe)
	if err != nil {
		return out, fmt.Errorf("event log: %w", err)
	}
	out = Outcome{Status: "complete", Result: res, Usage: gw.Usage(), Duration: time.Since(start), Replayed: cfg.Replay}
	if !prog.complete {
		out.Status = "aborted"
		out.Note = strings.Join(cov.Notes, "; ")
	}
	if err := b.WriteJSON("assessment/findings.json", res); err != nil {
		return out, err
	}
	caps, _ := yaml.Marshal(map[string]any{"run_id": m.RunID, "verdict": res.Verdict, "capabilities": res.Capabilities, "coverage": res.Coverage})
	if err := b.WriteFile("assessment/capabilities.yaml", caps); err != nil {
		return out, err
	}
	_ = b.WriteJSON("inference/usage.json", out.Usage)
	_ = b.WriteJSON("network/attempts.json", flows.Attempts())
	rep.Status, rep.Note, rep.Duration = out.Status, out.Note, out.Duration
	rep.Result, rep.Usage, rep.Evidence = res, out.Usage, cited
	var html, js bytes.Buffer
	if err := rep.WriteHTML(&html); err != nil {
		return out, err
	}
	if err := rep.WriteJSON(&js); err != nil {
		return out, err
	}
	if err := b.WriteFile("assessment/report.html", html.Bytes()); err != nil {
		return out, err
	}
	if err := b.WriteFile("assessment/report.json", js.Bytes()); err != nil {
		return out, err
	}
	if err := b.Close(); err != nil {
		return out, err
	}
	return out, evidence.WriteIntegrity(b.Dir)
}
