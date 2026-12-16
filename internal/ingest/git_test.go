package ingest

import (
	"bytes"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5/memfs"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"

	"github.com/osaljehani/detonix/internal/evidence"
)

// memRepo builds a repository in memory with one commit.
func memRepo(t *testing.T, files map[string]string, symlinks map[string]string) *git.Repository {
	t.Helper()
	fs := memfs.New()
	repo, err := git.Init(memory.NewStorage(), fs)
	if err != nil {
		t.Fatal(err)
	}
	wt, _ := repo.Worktree()
	for name, content := range files {
		f, _ := fs.Create(name)
		f.Write([]byte(content))
		f.Close()
		wt.Add(name)
	}
	for name, target := range symlinks {
		fs.Symlink(target, name)
		wt.Add(name)
	}
	_, err = wt.Commit("init", &git.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Unix(1700000000, 0)}})
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestRepositoryTreeBecomesTheSameArtifactAsTheSameDirectory(t *testing.T) {
	files := map[string]string{"SKILL.md": "# skill", "scripts/run.sh": "echo hi"}
	repo := memRepo(t, files, nil)
	var buf bytes.Buffer
	art, err := fromRepo(repo, "https://example.com/a/b", &buf, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	fromDir, _ := FromDir(writeTree(t, files), &bytes.Buffer{}, DefaultLimits())
	if art.Kind != KindGit || len(art.Commit) != 40 {
		t.Fatalf("kind=%s commit=%q", art.Kind, art.Commit)
	}
	if art.Digest != fromDir.Digest {
		t.Fatal("a repository and a directory with the same files have different digests")
	}
}

func TestRepositorySymlinksAreRecordedNotResolved(t *testing.T) {
	repo := memRepo(t, map[string]string{"SKILL.md": "x"}, map[string]string{"link": "/etc/shadow"})
	art, err := fromRepo(repo, "https://example.com/a/b", &bytes.Buffer{}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if e := names(art)["link"]; e.Type != evidence.TypeSymlink || e.Linkname != "/etc/shadow" {
		t.Fatalf("symlink entry = %+v", e)
	}
}
