package ingest

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"

	"github.com/osaljehani/detonix/internal/evidence"
)

// cloneTimeout bounds how long a fetch may take.
const cloneTimeout = 2 * time.Minute

// FromGit fetches the tip of a repository over https into memory and takes in its tree. The
// source may end in "#<branch-or-tag>". No working tree is created, no submodule is fetched
// and no credential is offered.
func FromGit(source string, w io.Writer) (Artifact, error) {
	repoURL, ref, _ := strings.Cut(source, "#")
	if _, err := checkRemote(repoURL); err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), cloneTimeout)
	defer cancel()
	opts := &git.CloneOptions{
		URL:               repoURL,
		Depth:             1,
		SingleBranch:      true,
		Tags:              git.NoTags,
		RecurseSubmodules: git.NoRecurseSubmodules,
	}
	var repo *git.Repository
	var err error
	if ref == "" {
		repo, err = git.CloneContext(ctx, memory.NewStorage(), nil, opts)
	} else {
		for _, name := range []plumbing.ReferenceName{plumbing.NewBranchReferenceName(ref), plumbing.NewTagReferenceName(ref)} {
			opts.ReferenceName = name
			if repo, err = git.CloneContext(ctx, memory.NewStorage(), nil, opts); err == nil {
				break
			}
		}
	}
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: fetch: %w", source, err)
	}
	return fromRepo(repo, source, w)
}

// fromRepo writes the tree of HEAD as a normalised artifact.
func fromRepo(repo *git.Repository, source string, w io.Writer) (Artifact, error) {
	head, err := repo.Head()
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
	}
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
	}
	tree, err := commit.Tree()
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
	}
	b := newBuilder()
	walker := object.NewTreeWalker(tree, true, nil)
	defer walker.Close()
	for {
		name, entry, err := walker.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
		}
		switch entry.Mode {
		case filemode.Dir:
			if err := b.add(name, &member{typ: evidence.TypeDir}); err != nil {
				return Artifact{}, err
			}
		case filemode.Submodule:
			b.note("left out %s: submodules are not fetched", name)
		case filemode.Regular, filemode.Deprecated, filemode.Executable, filemode.Symlink:
			blob, err := repo.BlobObject(entry.Hash)
			if err != nil {
				return Artifact{}, fmt.Errorf("ingest %s: %s: %w", source, name, err)
			}
			if blob.Size > Limits.MaxFileBytes {
				return Artifact{}, fmt.Errorf("%w: %q is larger than %d bytes", evidence.ErrLimit, name, Limits.MaxFileBytes)
			}
			r, err := blob.Reader()
			if err != nil {
				return Artifact{}, err
			}
			data, err := readLimited(r, name)
			r.Close()
			if err != nil {
				return Artifact{}, err
			}
			m := &member{typ: evidence.TypeFile, exec: entry.Mode == filemode.Executable, content: data}
			if entry.Mode == filemode.Symlink {
				m = &member{typ: evidence.TypeSymlink, link: string(data)}
			}
			if err := b.add(name, m); err != nil {
				return Artifact{}, err
			}
		default:
			b.note("left out %s: unsupported tree entry", name)
		}
	}
	return b.finish(w, Artifact{Source: source, Kind: KindGit, Commit: head.Hash().String()})
}
