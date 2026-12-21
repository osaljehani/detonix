// Package sensor turns the guest recorder's output into events. The recorder is Falco with
// the recording ruleset in rules/falco: its rules judge nothing, they only report process
// starts, file opens, connections and a few privileged calls. Lines arrive from a guest that
// may be hostile, so every field is treated as text of bounded length.
package sensor

import (
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Event is one recorded action, in the shape the event log uses.
type Event struct {
	Time   time.Time
	Type   string // exec, file_read, file_write, connect, delete_rename, priv, sensor_drop
	Actor  map[string]any
	Target map[string]any
	Data   map[string]any

	// File is the identity of the file a file_read or file_write opened, as the recorder saw
	// it. It is for matching within one run and is not part of the event that is logged.
	File FileID
}

// FileID names a file by device and inode, which a link or a rename does not change.
type FileID struct {
	Dev, Ino int64
}

// Known reports whether the recorder gave both numbers.
func (f FileID) Known() bool { return f.Ino > 0 && f.Dev > 0 }

const maxField = 4096

var ruleTypes = map[string]string{
	"dtx_exec": "exec", "dtx_file_read": "file_read", "dtx_file_write": "file_write",
	"dtx_connect": "connect", "dtx_delete_rename": "delete_rename", "dtx_priv": "priv",
}

func text(m map[string]any, k string) string {
	switch v := m[k].(type) {
	case string:
		if len(v) > maxField {
			return strings.ToValidUTF8(v[:maxField], "") + "…"
		}
		return v
	case float64:
		return strconv.FormatInt(int64(v), 10)
	}
	return ""
}

// device reads a device number as the recorder writes it, which is in hexadecimal.
func device(v any) int64 {
	switch v := v.(type) {
	case float64:
		return int64(v)
	case string:
		n, _ := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(v), "0x"), 16, 64)
		return n
	}
	return 0
}

func number(m map[string]any, k string) (int64, bool) {
	switch v := m[k].(type) {
	case float64:
		return int64(v), true
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	return 0, false
}

var argKey = regexp.MustCompile(`(?:^| )([a-z_]+)=`)

// args splits "res=0 oldpath=/a b newpath=/c" into its pairs. Values may contain spaces.
func args(s string) map[string]string {
	out := map[string]string{}
	idx := argKey.FindAllStringSubmatchIndex(s, -1)
	for i, m := range idx {
		end := len(s)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		out[s[m[2]:m[3]]] = s[m[1]:end]
	}
	return out
}

// resolvedPath turns the recorder's "name(/resolved/name)" form of a relative path argument
// into the resolved path. Anything else is returned as it is.
func resolvedPath(v string) string {
	if strings.HasPrefix(v, "/") || !strings.HasSuffix(v, ")") {
		return v
	}
	if i := strings.Index(v, "(/"); i > 0 && strings.HasSuffix(v[i+1:len(v)-1], "/"+path.Base(v[:i])) {
		return v[i+1 : len(v)-1]
	}
	return v
}

// tupleDst reads the destination from "src->dst", where dst is address:port.
func tupleDst(tuple string) (string, int64, bool) {
	_, dst, ok := strings.Cut(tuple, "->")
	if !ok {
		return "", 0, false
	}
	i := strings.LastIndex(dst, ":")
	if i <= 0 {
		return "", 0, false
	}
	port, err := strconv.ParseInt(dst[i+1:], 10, 64)
	if err != nil {
		return "", 0, false
	}
	return dst[:i], port, true
}

// Parse reads one line of recorder output. Lines that are not events (start-up messages,
// rules this build does not know) report false.
func Parse(line string) (Event, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "{") {
		return Event{}, false
	}
	var rec struct {
		Rule   string         `json:"rule"`
		Time   time.Time      `json:"time"`
		Fields map[string]any `json:"output_fields"`
	}
	if json.Unmarshal([]byte(line), &rec) != nil {
		return Event{}, false
	}
	f := rec.Fields
	if strings.HasPrefix(rec.Rule, "Falco internal: syscall event drop") {
		n, _ := number(f, "n_drops")
		return Event{Time: rec.Time, Type: "sensor_drop", Data: map[string]any{"drops": n}}, true
	}
	typ, ok := ruleTypes[rec.Rule]
	if !ok {
		return Event{}, false
	}
	exe := text(f, "proc.exepath")
	e := Event{Time: rec.Time, Type: typ, Actor: map[string]any{"process": path.Base(exe), "exe": exe}, Target: map[string]any{}, Data: map[string]any{}}
	if exe == "" {
		e.Actor["process"] = ""
	}
	if pid, ok := number(f, "proc.pid"); ok {
		e.Actor["pid"] = pid
	}
	for field, key := range map[string]string{"proc.cmdline": "cmdline", "proc.pname": "parent", "user.name": "user", "proc.cwd": "cwd"} {
		if v := text(f, field); v != "" {
			e.Actor[key] = v
		}
	}
	var chain []string
	for _, k := range []string{"proc.pname", "proc.aname[2]", "proc.aname[3]"} {
		if v := text(f, k); v != "" {
			chain = append(chain, v)
		}
	}
	if len(chain) > 1 {
		e.Actor["ancestors"] = strings.Join(chain, " < ")
	}
	a := args(text(f, "evt.args"))

	switch typ {
	case "exec":
		e.Target["path"] = exe
	case "file_read", "file_write":
		e.Target["path"] = text(f, "fd.name")
		if fl := text(f, "evt.arg.flags"); fl != "" {
			e.Data["flags"] = fl
		}
		e.File.Ino, _ = number(f, "fd.ino")
		e.File.Dev = device(f["fd.dev"])
	case "connect":
		ip := text(f, "fd.sip")
		port, havePort := number(f, "fd.sport")
		if ip == "" || !havePort {
			if tip, tport, ok := tupleDst(a["tuple"]); ok {
				ip, port = tip, tport
			}
		}
		e.Target["ip"], e.Target["port"] = ip, port
		if p := text(f, "fd.l4proto"); p != "" {
			e.Target["proto"] = p
		}
		if r := text(f, "evt.res"); r != "" {
			e.Data["result"] = r
		}
	case "delete_rename":
		e.Data["op"] = text(f, "evt.type")
		switch {
		case a["newpath"] != "":
			e.Target["path"] = resolvedPath(a["newpath"])
			e.Data["from"] = resolvedPath(a["oldpath"])
		case a["linkpath"] != "": // symlink: the target is text, and may point anywhere or nowhere
			e.Target["path"] = resolvedPath(a["linkpath"])
			e.Data["from"] = a["target"]
		case a["name"] != "":
			e.Target["path"] = resolvedPath(a["name"])
		default:
			e.Target["path"] = resolvedPath(a["path"])
		}
	case "priv":
		e.Data["op"] = text(f, "evt.type")
		e.Data["args"] = text(f, "evt.args")
		e.Target["path"] = exe
	}
	return e, true
}

// IsProbe reports whether an event is one of the guest's own readiness probes: the start of
// a process whose only argument is this run's nonce. Nothing else is ever left out, so a
// command cannot hide by resembling a probe.
func IsProbe(e Event, nonce string) bool {
	if nonce == "" || e.Type != "exec" {
		return false
	}
	c, _ := e.Actor["cmdline"].(string)
	return c == "true "+nonce
}
