package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/osaljehani/detonix/internal/evidence"
)

// FromGit fetches the tip of a repository over https and takes in its tree. The source may
// end in "#<branch-or-tag>". No working tree is created, no submodule is fetched and no
// credential is offered. Every byte received counts against lim.MaxFetchBytes, the fetch
// stops at lim.FetchTimeout, the pack is checked against the limits before it is parsed, and
// the repository is kept in a temporary directory on disk, so a large or hostile repository
// cannot exhaust host memory.
func FromGit(source string, w io.Writer, lim Limits) (Artifact, error) {
	repoURL, ref, _ := strings.Cut(source, "#")
	if _, err := checkRemote(repoURL); err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
	}
	useCountingTransport()
	budget := newFetchBudget(lim.MaxFetchBytes)
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), budgetKey{}, budget), lim.FetchTimeout)
	defer cancel()
	tmp, err := os.MkdirTemp("", "detonix-fetch-")
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
	}
	defer os.RemoveAll(tmp)

	clone := func(name plumbing.ReferenceName) (*git.Repository, error) {
		dir, err := os.MkdirTemp(tmp, "repo-")
		if err != nil {
			return nil, err
		}
		st := newSpoolStorage(dir, lim)
		defer func() {
			if err != nil {
				st.Close()
			}
		}()
		repo, err := git.CloneContext(ctx, st, nil, &git.CloneOptions{
			URL:               repoURL,
			ReferenceName:     name,
			Depth:             1,
			SingleBranch:      true,
			Tags:              git.NoTags,
			RecurseSubmodules: git.NoRecurseSubmodules,
		})
		switch {
		case err == nil:
			return repo, nil
		case budget.exceeded.Load():
			err = budget.err()
		case st.refused != nil:
			err = st.refused
		}
		return nil, err
	}
	var repo *git.Repository
	if ref == "" {
		repo, err = clone("")
	} else {
		for _, name := range []plumbing.ReferenceName{plumbing.NewBranchReferenceName(ref), plumbing.NewTagReferenceName(ref)} {
			if repo, err = clone(name); err == nil || errors.Is(err, evidence.ErrLimit) {
				break
			}
		}
	}
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: fetch: %w", source, err)
	}
	defer repo.Storer.(*spoolStorage).Close()
	return fromRepo(repo, source, w, lim)
}

// fromRepo writes the tree of HEAD as a normalised artifact.
func fromRepo(repo *git.Repository, source string, w io.Writer, lim Limits) (Artifact, error) {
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
	b := newBuilder(lim)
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
			if blob.Size > lim.MaxFileBytes {
				return Artifact{}, fmt.Errorf("%w: %q is larger than %d bytes", evidence.ErrLimit, name, lim.MaxFileBytes)
			}
			// File content stays in the clone until the tar is written; link targets are short.
			m := &member{typ: evidence.TypeFile, exec: entry.Mode == filemode.Executable, size: blob.Size, open: blob.Reader}
			if entry.Mode == filemode.Symlink {
				r, err := blob.Reader()
				if err != nil {
					return Artifact{}, err
				}
				link, err := readLink(r, name)
				r.Close()
				if err != nil {
					return Artifact{}, err
				}
				m = &member{typ: evidence.TypeSymlink, link: link}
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
