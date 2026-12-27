// Package projdir decides whether a folder belongs to a linked project. A
// project is a git repository with all its worktrees, one folder of such a
// repository, or a plain folder outside git. The package reads git's own
// files and runs no git command.
package projdir

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxLinkFile caps the files that connect a worktree with its repository.
// Each holds one path.
const maxLinkFile = 4 << 10

const separator = string(filepath.Separator)

// Place says where a folder lies. All paths are absolute and free of
// symlinks, except Rel inside a repository.
type Place struct {
	// Repo is the common git directory, "" outside git.
	Repo string
	// Main is the folder of the main checkout, "" when the repository has
	// none beside its git directory, such as a bare one.
	Main string
	// Rel is the path inside the checkout, "" at its top. Outside git it is
	// the absolute folder itself.
	Rel string
	// Worktree is set in a checkout made by git worktree add.
	Worktree bool

	// dir is the folder itself, which Repo and Rel do not give for a
	// worktree. A project outside git needs it.
	dir string
}

// Root is the folder of a project. With Repo set, Rel is the folder in every
// checkout of that repository and "" means all of it. With Repo empty, Dir
// is the folder.
type Root struct{ Repo, Rel, Dir string }

// Choice is one folder that the setup command can offer.
type Choice struct {
	Root Root
	// Folder is the one to show: the folder in the main checkout, also from
	// inside a worktree. A repository without a main checkout shows its git
	// directory, and for a single folder the one in the current worktree.
	Folder string
}

// Contains reports whether p, as returned by Find, belongs to the project.
// A repository nested in another one is not part of the outer one, but a
// project outside git holds everything below its folder, repositories
// included.
func (r Root) Contains(p Place) bool {
	if r.Repo != "" {
		return p.Repo == r.Repo && (r.Rel == "" || within(r.Rel, p.Rel))
	}
	dir := p.dir
	if p.Repo == "" {
		dir = p.Rel
	}
	return filepath.IsAbs(r.Dir) && within(r.Dir, dir)
}

// Refused returns why r can never be a project, or nil: it is, or contains,
// the home folder or a temporary one, or is not a root as Choices gives it. A
// repository is asked of its main checkout only.
func (r Root) Refused() error {
	switch {
	case r.Repo == "" && (r.Rel != "" || !filepath.IsAbs(r.Dir)),
		r.Repo != "" && (r.Dir != "" || !filepath.IsAbs(r.Repo)),
		r.Rel != "" && (!filepath.IsLocal(r.Rel) || r.Rel == "."):
		return errors.New("projdir: not the root of a project")
	}
	refused, err := refusedRoots()
	if err != nil {
		return err
	}
	if folder := r.folder(); folder != "" {
		return refused.check(folder)
	}
	return nil
}

// Refused returns why no session at p can be in a project, or nil: p is in a
// worktree whose top is, or contains, the home folder or a temporary one,
// such as one checked out as the home folder.
func (p Place) Refused() error {
	if !p.Worktree {
		return nil
	}
	refused, err := refusedRoots()
	if err != nil {
		return err
	}
	return refused.check(strings.TrimSuffix(strings.TrimSuffix(p.dir, p.Rel), separator))
}

// folder returns the folder of r in the main checkout. Without one it is
// the git directory for the whole repository and "" for a folder in it.
func (r Root) folder() string {
	switch main := mainCheckout(r.Repo); {
	case r.Repo == "":
		return r.Dir
	case main != "":
		return filepath.Join(main, r.Rel)
	case r.Rel == "":
		return r.Repo
	}
	return ""
}

// mainCheckout returns the folder beside a common git directory, "" when it
// has none.
func mainCheckout(repo string) string {
	if filepath.Base(repo) != ".git" {
		return ""
	}
	return filepath.Dir(repo)
}

// within reports whether path is dir or lies below it, by whole elements.
func within(dir, path string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, separator)+separator)
}

// Find says where the absolute folder dir lies: the first .git on the way up
// decides. An error means that the folder belongs to no project, such as a
// submodule or a worktree its repository does not know.
func Find(dir string) (Place, error) {
	p, _, err := find(dir)
	return p, err
}

// find is Find and also returns the top of the checkout, "" outside git.
func find(dir string) (p Place, top string, err error) {
	if !filepath.IsAbs(dir) {
		return Place{}, "", fmt.Errorf("projdir: %q is not an absolute path", dir)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return Place{}, "", fmt.Errorf("projdir: the folder cannot be resolved: %w", cause(err))
	}
	if fi, err := os.Stat(dir); err != nil {
		return Place{}, "", fmt.Errorf("projdir: %q: %w", dir, cause(err))
	} else if !fi.IsDir() {
		return Place{}, "", fmt.Errorf("projdir: %q is not a folder", dir)
	}
	for top = dir; ; top = filepath.Dir(top) {
		git := filepath.Join(top, ".git")
		// A symlink is refused below: with it any folder could claim a
		// repository that knows nothing of it.
		fi, err := os.Lstat(git)
		if errors.Is(err, fs.ErrNotExist) {
			if top == filepath.Dir(top) {
				return Place{Rel: dir, dir: dir}, "", nil
			}
			continue
		}
		if err != nil {
			return Place{}, "", fmt.Errorf("projdir: %q: %w", git, cause(err))
		}
		p := Place{Repo: git, dir: dir}
		switch {
		case fi.IsDir():
		case fi.Mode().IsRegular():
			p.Worktree = true
			if p.Repo, err = commonDir(top); err != nil {
				return Place{}, "", fmt.Errorf("projdir: %q: %w", git, err)
			}
		default:
			return Place{}, "", fmt.Errorf("projdir: %q is neither a folder nor a file", git)
		}
		p.Main = mainCheckout(p.Repo)
		if dir != top {
			p.Rel = strings.TrimPrefix(dir[len(top):], separator)
		}
		return p, top, nil
	}
}

// commonDir returns the common git directory of the worktree at top. Both
// ends have to agree: the .git file names an entry in the worktrees folder
// of a repository, and that entry names this .git file.
func commonDir(top string) (string, error) {
	path, err := readLink(filepath.Join(top, ".git"), "gitdir: ")
	if err != nil {
		return "", err
	}
	entry, err := resolve(top, path)
	if err != nil {
		return "", fmt.Errorf("the repository entry it names is gone: %w", err)
	}
	worktrees := filepath.Dir(entry)
	if filepath.Base(worktrees) != "worktrees" {
		return "", errors.New("it names no worktree entry, as in a submodule")
	}
	common := filepath.Dir(worktrees)

	if path, err = readLink(filepath.Join(entry, "commondir"), ""); err != nil {
		return "", fmt.Errorf("commondir of the repository entry: %w", err)
	}
	if got, err := resolve(entry, path); err != nil || got != common {
		return "", errors.New("the entry it names lies outside its repository")
	}

	if path, err = readLink(filepath.Join(entry, "gitdir"), ""); err != nil {
		return "", fmt.Errorf("gitdir of the repository entry: %w", err)
	}
	// Only the folder is resolved, so that a symlink named .git in another
	// folder does not count as this file.
	folder, ok := strings.CutSuffix(path, separator+".git")
	if !ok {
		return "", errors.New("the repository entry names no .git file")
	}
	if got, err := resolve(entry, folder+separator); err != nil || got != top {
		return "", errors.New("the repository names another folder for this worktree")
	}
	return common, nil
}

// resolve returns path, taken from base when it is relative, without
// symlinks. It does not clean the path first, since that would drop a
// symlink in front of "..".
func resolve(base, path string) (string, error) {
	if !filepath.IsAbs(path) {
		path = base + separator + path
	}
	path, err := filepath.EvalSymlinks(path)
	return path, cause(err)
}

// readLink reads the path in one of git's link files. It neither follows a
// symlink nor waits for a pipe.
func readLink(file, prefix string) (string, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", cause(err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", cause(err)
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxLinkFile+1))
	if err != nil {
		return "", cause(err)
	}
	return parseLink(b, prefix)
}

// parseLink returns the path in b: one line that starts with prefix. Spaces
// at its end belong to the path.
func parseLink(b []byte, prefix string) (string, error) {
	if len(b) > maxLinkFile {
		return "", errors.New("the file is too large")
	}
	path, ok := strings.CutPrefix(string(b), prefix)
	path = strings.TrimRight(path, "\r\n")
	if !ok || path == "" || strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("the file does not hold a path as git writes it")
	}
	return path, nil
}

// cause drops the path from a file error. It can come out of a file that
// anyone wrote, and the error may be shown or logged.
func cause(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return err
}

// Choices returns the folders that a project set up in dir can have: in a
// repository all of it and, below its top, only dir; outside git only dir.
// Inside a worktree they mean the repository it belongs to. Folders that
// can never be a project are left out, and with none left that is the error.
func Choices(dir string) ([]Choice, error) {
	p, top, err := find(dir)
	if err != nil {
		return nil, err
	}
	refused, err := refusedRoots()
	if err != nil {
		return nil, err
	}
	var out []Choice
	// offer checks the folder shown and the one in the current checkout,
	// which differ in a worktree.
	offer := func(r Root, here string) {
		folder := r.folder()
		if folder == "" {
			folder = here
		}
		if e := refused.check(folder, here); e != nil {
			err = e
			return
		}
		out = append(out, Choice{Root: r, Folder: folder})
	}
	if p.Repo == "" {
		offer(Root{Dir: p.dir}, p.dir)
	} else {
		offer(Root{Repo: p.Repo}, top)
		if p.Rel != "" {
			offer(Root{Repo: p.Repo, Rel: p.Rel}, p.dir)
		}
	}
	if len(out) == 0 {
		return nil, err
	}
	return out, nil
}

type refusedRoot struct {
	why string
	fi  fs.FileInfo
}

type refusedList []refusedRoot

// refusedRoots returns the folders that hold everything a person does, or
// what any program drops there, and then every folder that contains one.
func refusedRoots() (refusedList, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("projdir: the home folder is unknown: %w", err)
	}
	var l, above refusedList
	for _, r := range []struct{ what, dir string }{
		{"the home folder", home},
		{"the top of the file system", separator},
		{"a temporary folder", os.TempDir()},
		{"a temporary folder", "/tmp"},
		{"a temporary folder", "/var/tmp"},
	} {
		dir, err := filepath.EvalSymlinks(r.dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("projdir: %s cannot be checked: %w", r.what, cause(err))
		}
		for first := true; ; first = false {
			fi, err := os.Stat(dir)
			if err != nil {
				return nil, fmt.Errorf("projdir: %s cannot be checked: %w", r.what, cause(err))
			}
			if first {
				l = append(l, refusedRoot{"is " + r.what, fi})
			} else {
				above = append(above, refusedRoot{"contains " + r.what, fi})
			}
			if dir == filepath.Dir(dir) {
				break
			}
			dir = filepath.Dir(dir)
		}
	}
	return append(l, above...), nil
}

// check compares the folders themselves and not their paths, so neither a
// symlink nor another spelling gets past it.
func (l refusedList) check(dirs ...string) error {
	for _, dir := range dirs {
		fi, err := os.Stat(dir)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			// The main checkout need not have every folder of a worktree.
			continue
		}
		if err != nil {
			return fmt.Errorf("projdir: %q: %w", dir, cause(err))
		}
		for _, r := range l {
			if os.SameFile(fi, r.fi) {
				return fmt.Errorf("projdir: %q %s and cannot be a project", dir, r.why)
			}
		}
	}
	return nil
}
