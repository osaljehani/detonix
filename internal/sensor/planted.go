package sensor

import (
	"sort"
	"sync"
)

// Planted recognises events that touch the files holding planted secrets. A path is only the
// name a file was planted under: a symbolic link, a hard link or a renamed directory gives
// the same file another name, and the recorder reports the name that was used. So the files
// are also known by device and inode, which the recorder reports for every open and which no
// renaming changes. Those numbers are learnt from the recorder itself, by opening each file
// once before anything untrusted runs: see LearnCommand.
type Planted struct {
	paths map[string][]string // absolute guest path → canary ids

	mu       sync.Mutex
	learning bool
	files    map[FileID]plantedFile
}

type plantedFile struct {
	path string
	ids  []string
}

// NewPlanted takes the planted paths and the ids of the canaries in each.
func NewPlanted(paths map[string][]string) *Planted {
	return &Planted{paths: paths, files: map[FileID]plantedFile{}}
}

// LearnName is the name the learning command runs under.
const LearnName = "dtx-learn"

// LearnCommand is a command that opens every planted file for reading and reads nothing. It
// is to be run as root between Learning(true) and Learning(false).
func (p *Planted) LearnCommand() []string {
	paths := make([]string, 0, len(p.paths))
	for path := range p.paths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return append([]string{"sh", "-c", `for f; do true < "$f"; done 2>/dev/null; true`, LearnName}, paths...)
}

// Learning says whether reads of the planted paths are the supervisor's own, made to learn
// the files' identities. Outside that window nothing is learnt: by then the name may be a
// link somebody else made.
func (p *Planted) Learning(on bool) {
	p.mu.Lock()
	p.learning = on
	p.mu.Unlock()
}

// Unknown is how many planted paths have no identity yet.
func (p *Planted) Unknown() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := map[string]bool{}
	for _, f := range p.files {
		seen[f.path] = true
	}
	return len(p.paths) - len(seen)
}

// Tag marks an event that touches a planted file with the ids of the canaries in it, and,
// when the file went by another name, with the path it was planted under.
func (p *Planted) Tag(e *Event) {
	path, _ := e.Target["path"].(string)
	if path == "" {
		return
	}
	ids := p.paths[path]
	if e.File.Known() {
		p.mu.Lock()
		if len(ids) > 0 {
			if p.learning && e.Type == "file_read" {
				p.files[e.File] = plantedFile{path: path, ids: ids}
			}
		} else if f, ok := p.files[e.File]; ok {
			ids = f.ids
			if e.Data == nil {
				e.Data = map[string]any{}
			}
			e.Data["canary_path"] = f.path
		}
		p.mu.Unlock()
	}
	if len(ids) > 0 {
		if e.Data == nil {
			e.Data = map[string]any{}
		}
		e.Data["canary_ids"] = ids
	}
}
