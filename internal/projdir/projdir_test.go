package projdir

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// tempDir returns a fresh folder without symlinks in its path, which on
// macOS t.TempDir has.
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// git runs git in dir without any configuration or repository from outside.
func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{
		"-c", "user.name=test", "-c", "user.email=test@example.com",
		"-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always",
	}, args...)...)
	cmd.Dir = dir
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func mkdir(t *testing.T, elem ...string) string {
	t.Helper()
	dir := filepath.Join(elem...)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, file, text string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, name string) string {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
	return name
}

func rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// repoWithWorktree makes base/main with a worktree base/wt.
func repoWithWorktree(t *testing.T, base string) (main, wt string) {
	t.Helper()
	main, wt = filepath.Join(base, "main"), filepath.Join(base, "wt")
	newRepo(t, main)
	git(t, main, "worktree", "add", "-b", "wt", wt)
	return main, wt
}

func newRepo(t *testing.T, dir string) {
	t.Helper()
	mkdir(t, dir)
	git(t, dir, "init")
	git(t, dir, "commit", "--allow-empty", "-m", "first")
}

func find1(t *testing.T, dir string) Place {
	t.Helper()
	p, err := Find(dir)
	if err != nil {
		t.Fatalf("Find(%q): %v", dir, err)
	}
	return p
}

func checkFind(t *testing.T, dir string, want Place) {
	t.Helper()
	got := find1(t, dir)
	got.dir = ""
	if got != want {
		t.Errorf("Find(%q) = %+v, want %+v", dir, got, want)
	}
}

func TestFindBothEndsAgree(t *testing.T) {
	base := tempDir(t)
	main, wt := repoWithWorktree(t, base)
	repo := filepath.Join(main, ".git")
	inner := filepath.Join(main, ".claude", "worktrees", "x")
	git(t, main, "worktree", "add", "-b", "inner", inner)

	checkFind(t, main, Place{Repo: repo, Main: main})
	checkFind(t, mkdir(t, main, "a", "b"), Place{Repo: repo, Main: main, Rel: "a/b"})
	checkFind(t, wt, Place{Repo: repo, Main: main, Worktree: true})
	checkFind(t, mkdir(t, wt, "a", "b"), Place{Repo: repo, Main: main, Rel: "a/b", Worktree: true})
	checkFind(t, mkdir(t, inner, "a"), Place{Repo: repo, Main: main, Rel: "a", Worktree: true})
	checkFind(t, symlink(t, filepath.Join(wt, "a"), filepath.Join(base, "link")),
		Place{Repo: repo, Main: main, Rel: "a", Worktree: true})

	plain := mkdir(t, base, "plain", "sub")
	checkFind(t, plain, Place{Rel: plain})
}

// Git writes both files with relative paths under
// worktree.useRelativePaths, which only newer versions know.
func TestFindRelativePaths(t *testing.T) {
	base := tempDir(t)
	main, wt := repoWithWorktree(t, base)
	write(t, filepath.Join(wt, ".git"), "gitdir: ../main/.git/worktrees/wt\n")
	write(t, filepath.Join(main, ".git", "worktrees", "wt", "gitdir"), "../../../../wt/.git\n")
	want := Place{Repo: filepath.Join(main, ".git"), Main: main, Worktree: true}
	checkFind(t, wt, want)

	moved := filepath.Join(tempDir(t), "moved")
	rename(t, base, moved)
	main = filepath.Join(moved, "main")
	checkFind(t, filepath.Join(moved, "wt"),
		Place{Repo: filepath.Join(main, ".git"), Main: main, Worktree: true})
}

func TestFindBareRepository(t *testing.T) {
	base := tempDir(t)
	src, bare, wt := filepath.Join(base, "src"), filepath.Join(base, "repo.git"), filepath.Join(base, "wt")
	newRepo(t, src)
	git(t, base, "clone", "--bare", src, bare)
	git(t, bare, "worktree", "add", "-b", "wt", wt)
	sub := mkdir(t, wt, "a")
	checkFind(t, sub, Place{Repo: bare, Rel: "a", Worktree: true})

	checkChoices(t, sub,
		Choice{Root: Root{Repo: bare}, Folder: bare},
		Choice{Root: Root{Repo: bare, Rel: "a"}, Folder: sub})
}

func TestFindRefuses(t *testing.T) {
	// Each case gets a repository base/main with a worktree base/wt and
	// returns the folder that must not count.
	entry := func(base string) string { return filepath.Join(base, "main", ".git", "worktrees", "wt") }
	gitFile := func(t *testing.T, base, text string) string {
		dir := mkdir(t, base, "other")
		write(t, filepath.Join(dir, ".git"), text)
		return dir
	}
	inWorktree := func(change func(t *testing.T, base string)) func(*testing.T, string) string {
		return func(t *testing.T, base string) string {
			change(t, base)
			return filepath.Join(base, "wt")
		}
	}
	for _, tc := range []struct {
		name, want string
		make       func(t *testing.T, base string) string
	}{
		{"copied .git file", "names another folder", func(t *testing.T, base string) string {
			return gitFile(t, base, "gitdir: "+entry(base)+"\n")
		}},
		{"hard link to the .git file", "names another folder", func(t *testing.T, base string) string {
			dir := mkdir(t, base, "other")
			if err := os.Link(filepath.Join(base, "wt", ".git"), filepath.Join(dir, ".git")); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"symlink to the .git file", "neither a folder nor a file", func(t *testing.T, base string) string {
			dir := mkdir(t, base, "other")
			symlink(t, filepath.Join(base, "wt", ".git"), filepath.Join(dir, ".git"))
			return dir
		}},
		{"symlink to the .git folder", "neither a folder nor a file", func(t *testing.T, base string) string {
			dir := mkdir(t, base, "other")
			symlink(t, filepath.Join(base, "main", ".git"), filepath.Join(dir, ".git"))
			return dir
		}},
		{"entry outside the repository", "outside its repository", func(t *testing.T, base string) string {
			fake := mkdir(t, base, "fake", "worktrees", "wt")
			write(t, filepath.Join(fake, "commondir"), filepath.Join(base, "main", ".git")+"\n")
			write(t, filepath.Join(fake, "gitdir"), filepath.Join(base, "other", ".git")+"\n")
			return gitFile(t, base, "gitdir: "+fake+"\n")
		}},
		{"entry below another folder", "names no worktree entry", func(t *testing.T, base string) string {
			fake := mkdir(t, base, "main", ".git", "elsewhere", "wt")
			write(t, filepath.Join(fake, "commondir"), "../..\n")
			write(t, filepath.Join(fake, "gitdir"), filepath.Join(base, "other", ".git")+"\n")
			return gitFile(t, base, "gitdir: "+fake+"\n")
		}},
		{"entry names another folder", "names another folder", inWorktree(func(t *testing.T, base string) {
			write(t, filepath.Join(entry(base), "gitdir"), filepath.Join(base, "main", ".git")+"\n")
		})},
		{"entry names another file", "names no .git file", inWorktree(func(t *testing.T, base string) {
			write(t, filepath.Join(entry(base), "gitdir"), filepath.Join(base, "wt", "x.git")+"\n")
		})},
		{"entry reaches here through a .git symlink", "names another folder", func(t *testing.T, base string) string {
			dir := gitFile(t, base, "gitdir: "+entry(base)+"\n")
			if err := os.Remove(filepath.Join(base, "wt", ".git")); err != nil {
				t.Fatal(err)
			}
			symlink(t, filepath.Join(dir, ".git"), filepath.Join(base, "wt", ".git"))
			return dir
		}},
		{"commondir is a symlink", "commondir of the repository entry", inWorktree(func(t *testing.T, base string) {
			file := filepath.Join(entry(base), "commondir")
			rename(t, file, filepath.Join(base, "commondir"))
			symlink(t, filepath.Join(base, "commondir"), file)
		})},
		{"commondir is a pipe", "not a regular file", inWorktree(func(t *testing.T, base string) {
			file := filepath.Join(entry(base), "commondir")
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(file, 0o600); err != nil {
				t.Fatal(err)
			}
		})},
		{"moved worktree", "names another folder", func(t *testing.T, base string) string {
			rename(t, filepath.Join(base, "wt"), filepath.Join(base, "moved"))
			return filepath.Join(base, "moved")
		}},
		{"moved repository", "is gone", inWorktree(func(t *testing.T, base string) {
			rename(t, filepath.Join(base, "main"), filepath.Join(base, "moved"))
		})},
		{"pruned entry", "is gone", inWorktree(func(t *testing.T, base string) {
			rename(t, filepath.Join(base, "wt"), filepath.Join(base, "away"))
			git(t, filepath.Join(base, "main"), "worktree", "prune")
			rename(t, filepath.Join(base, "away"), filepath.Join(base, "wt"))
		})},
		{"submodule", "submodule", func(t *testing.T, base string) string {
			newRepo(t, filepath.Join(base, "lib"))
			git(t, filepath.Join(base, "main"), "submodule", "add", filepath.Join(base, "lib"), "lib")
			return mkdir(t, base, "main", "lib", "src")
		}},
		{"separate git directory", "names no worktree entry", func(t *testing.T, base string) string {
			git(t, base, "init", "--separate-git-dir", filepath.Join(base, "store"), filepath.Join(base, "sep"))
			return filepath.Join(base, "sep")
		}},
		{"symlink loop", "cannot be resolved", func(t *testing.T, base string) string {
			symlink(t, filepath.Join(base, "one"), filepath.Join(base, "two"))
			return symlink(t, filepath.Join(base, "two"), filepath.Join(base, "one"))
		}},
		{"symlink loop in the .git file", "is gone", func(t *testing.T, base string) string {
			symlink(t, filepath.Join(base, "one"), filepath.Join(base, "one"))
			return gitFile(t, base, "gitdir: "+filepath.Join(base, "one")+"\n")
		}},
		{"unreadable .git file", "permission denied", inWorktree(func(t *testing.T, base string) {
			if os.Geteuid() == 0 {
				t.Skip("root can read every file")
			}
			if err := os.Chmod(filepath.Join(base, "wt", ".git"), 0); err != nil {
				t.Fatal(err)
			}
		})},
		{"huge .git file", "too large", func(t *testing.T, base string) string {
			return gitFile(t, base, "gitdir: "+entry(base)+strings.Repeat("\n", maxLinkFile))
		}},
		{"empty .git file", "as git writes it", func(t *testing.T, base string) string {
			return gitFile(t, base, "")
		}},
		{"missing folder", "cannot be resolved", func(_ *testing.T, base string) string {
			return filepath.Join(base, "none")
		}},
		{"a file", "is not a folder", func(t *testing.T, base string) string {
			write(t, filepath.Join(base, "file"), "")
			return filepath.Join(base, "file")
		}},
		{"relative path", "not an absolute path", func(*testing.T, string) string { return "." }},
		{"no path", "not an absolute path", func(*testing.T, string) string { return "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := tempDir(t)
			repoWithWorktree(t, base)
			dir := tc.make(t, base)
			p, err := Find(dir)
			if err == nil {
				t.Fatalf("Find(%q) = %+v, want an error", dir, p)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not say %q", err, tc.want)
			}
			if p != (Place{}) {
				t.Errorf("place %+v next to an error", p)
			}
		})
	}
}

func TestContains(t *testing.T) {
	base := tempDir(t)
	main, wt := repoWithWorktree(t, base)
	repo := filepath.Join(main, ".git")
	nested := filepath.Join(main, "a", "nested")
	newRepo(t, nested)
	plain := mkdir(t, base, "plain", "a")

	whole := Root{Repo: repo}
	folder := Root{Repo: repo, Rel: "a"}
	outside := Root{Dir: plain}
	for _, tc := range []struct {
		name string
		root Root
		dir  string
		want bool
	}{
		{"whole, main checkout", whole, main, true},
		{"whole, below", whole, mkdir(t, main, "a", "b"), true},
		{"whole, worktree", whole, wt, true},
		{"whole, below in worktree", whole, mkdir(t, wt, "a", "b"), true},
		{"whole, nested repository", whole, nested, false},
		{"whole, beside", whole, base, false},
		{"folder", folder, filepath.Join(main, "a"), true},
		{"folder, below", folder, filepath.Join(main, "a", "b"), true},
		{"folder, worktree", folder, filepath.Join(wt, "a"), true},
		{"folder, below in worktree", folder, filepath.Join(wt, "a", "b"), true},
		{"folder, top", folder, main, false},
		{"folder, top of worktree", folder, wt, false},
		{"folder, sibling", folder, mkdir(t, main, "ab"), false},
		{"folder, same name deeper", folder, mkdir(t, main, "c", "a"), false},
		{"folder, nested repository", folder, nested, false},
		{"outside git", outside, plain, true},
		{"outside git, below", outside, mkdir(t, plain, "b"), true},
		{"outside git, above", outside, filepath.Dir(plain), false},
		{"outside git, sibling", outside, mkdir(t, base, "plain", "ab"), false},
		{"outside git, repository below", Root{Dir: base}, filepath.Join(main, "a"), true},
		{"outside git, worktree below", Root{Dir: wt}, filepath.Join(wt, "a"), true},
		{"outside git, worktree elsewhere", Root{Dir: main}, filepath.Join(wt, "a"), false},
		{"no root, outside git", Root{}, plain, false},
		{"no root, repository", Root{}, main, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.root.Contains(find1(t, tc.dir)); got != tc.want {
				t.Errorf("%+v contains %q: %v, want %v", tc.root, tc.dir, got, tc.want)
			}
		})
	}
	if whole.Contains(Place{}) || outside.Contains(Place{}) || (Root{}).Contains(Place{}) {
		t.Error("the empty place belongs to a project")
	}
}

func checkChoices(t *testing.T, dir string, want ...Choice) {
	t.Helper()
	got, err := Choices(dir)
	if err != nil {
		t.Fatalf("Choices(%q): %v", dir, err)
	}
	if len(got) != len(want) {
		t.Fatalf("Choices(%q) = %+v, want %+v", dir, got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("Choices(%q)[%d] = %+v, want %+v", dir, i, got[i], want[i])
		}
		if err := got[i].Root.Refused(); err != nil {
			t.Errorf("choice %+v is refused: %v", got[i], err)
		}
		if !got[i].Root.Contains(find1(t, dir)) {
			t.Errorf("choice %+v does not contain %q", got[i], dir)
		}
	}
}

func TestChoices(t *testing.T) {
	base := tempDir(t)
	main, wt := repoWithWorktree(t, base)
	repo := filepath.Join(main, ".git")
	whole := Choice{Root: Root{Repo: repo}, Folder: main}
	folder := Choice{Root: Root{Repo: repo, Rel: "a"}, Folder: filepath.Join(main, "a")}

	checkChoices(t, main, whole)
	checkChoices(t, wt, whole)
	// The main checkout has no folder a yet, then a file of that name.
	checkChoices(t, mkdir(t, wt, "a"), whole, folder)
	write(t, filepath.Join(main, "a"), "")
	checkChoices(t, mkdir(t, wt, "a", "b"), whole,
		Choice{Root: Root{Repo: repo, Rel: "a/b"}, Folder: filepath.Join(main, "a", "b")})

	plain := mkdir(t, base, "plain")
	checkChoices(t, plain, Choice{Root: Root{Dir: plain}, Folder: plain})

	if got, err := Choices(filepath.Join(base, "none")); err == nil {
		t.Errorf("a missing folder gives %+v", got)
	}
}

func TestRefusedRoots(t *testing.T) {
	base := tempDir(t)
	home, tmp := mkdir(t, base, "users", "home"), mkdir(t, base, "temp", "tmp")
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", tmp)

	refuse := func(dir, want string) {
		t.Helper()
		got, err := Choices(dir)
		if err == nil {
			t.Errorf("Choices(%q) = %+v, want an error", dir, got)
		} else if !strings.Contains(err.Error(), want) {
			t.Errorf("Choices(%q): %q does not say %q", dir, err, want)
		}
		if err := (Root{Dir: dir}).Refused(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Root{Dir: %q}.Refused() = %v, want %q", dir, err, want)
		}
	}
	for i, tc := range []struct{ dir, want string }{
		{home, "is the home folder"},
		{"/", "is the top of the file system"},
		{tmp, "is a temporary folder"},
		{"/tmp", "is a temporary folder"},
		{"/var/tmp", "is a temporary folder"},
		{filepath.Dir(home), "contains the home folder"},
		{filepath.Dir(tmp), "contains a temporary folder"},
		{base, "contains the home folder"},
		{"/var", "contains a temporary folder"},
	} {
		if _, err := os.Stat(tc.dir); err != nil {
			t.Logf("%s is not on this machine", tc.dir)
			continue
		}
		refuse(tc.dir, tc.want)
		refuse(symlink(t, tc.dir, filepath.Join(base, "link"+string(rune('a'+i)))), tc.want)
	}

	// What lies below or beside them can be a project.
	for _, dir := range []string{
		mkdir(t, home, "notes"), mkdir(t, tmp, "notes"), mkdir(t, base, "users", "homes"),
	} {
		checkChoices(t, dir, Choice{Root: Root{Dir: dir}, Folder: dir})
	}

	// A repository at the home folder would take in everything below it.
	newRepo(t, home)
	refuse(home, "is the home folder")
	notes := filepath.Join(home, "notes")
	checkChoices(t, notes, Choice{Root: Root{Repo: filepath.Join(home, ".git"), Rel: "notes"}, Folder: notes})

	// So would one above it, but not a folder in it beside the home folder.
	users := filepath.Dir(home)
	newRepo(t, users)
	refuse(users, "contains the home folder")
	for _, r := range []Root{{Repo: filepath.Join(home, ".git")}, {Repo: filepath.Join(users, ".git")}} {
		if r.Refused() == nil {
			t.Errorf("%+v is not refused", r)
		}
	}
	homes := filepath.Join(users, "homes")
	checkChoices(t, homes, Choice{Root: Root{Repo: filepath.Join(users, ".git"), Rel: "homes"}, Folder: homes})
	if r := (Root{Repo: filepath.Join(base, ".git"), Rel: "users"}); r.Refused() == nil {
		t.Errorf("%+v is not refused", r)
	}

	// So would one with a worktree there.
	main, _ := repoWithWorktree(t, mkdir(t, base, "repos"))
	wtHome := filepath.Join(base, "wthome")
	git(t, main, "worktree", "add", "-b", "home", wtHome)
	t.Setenv("HOME", wtHome)
	refuse(wtHome, "is the home folder")

	p, err := Find(mkdir(t, wtHome, "deep", "er"))
	if err != nil || !p.Worktree {
		t.Fatalf("%+v %v", p, err)
	}
	if err := p.Refused(); err == nil || !strings.Contains(err.Error(), "is the home folder") {
		t.Errorf("a place in a worktree that is the home folder: %v", err)
	}
	t.Setenv("HOME", home)
	if err := p.Refused(); err != nil {
		t.Errorf("a place in any other worktree: %v", err)
	}
	t.Setenv("HOME", "")
	if got, err := Choices(notes); err == nil {
		t.Errorf("without a home folder to compare: %+v", got)
	}
}

func TestRefusedMalformedRoot(t *testing.T) {
	base := tempDir(t)
	repo := filepath.Join(base, ".git")
	for _, r := range []Root{
		{}, {Dir: "a"}, {Repo: ".git"}, {Rel: "a"}, {Dir: base, Rel: "a"}, {Repo: repo, Dir: base},
		{Repo: repo, Rel: ".."}, {Repo: repo, Rel: "/a"}, {Repo: repo, Rel: "."},
	} {
		if r.Refused() == nil {
			t.Errorf("%+v is not refused", r)
		}
	}
}

func FuzzParseLink(f *testing.F) {
	for _, s := range []string{
		"gitdir: /a/.git/worktrees/b\n", "gitdir: ../a b \r\n", "gitdir: \n", "gitdir:/a", "../..\n", "", "a\nb\n", "a\x00b",
	} {
		f.Add([]byte(s), true)
		f.Add([]byte(s), false)
	}
	f.Fuzz(func(t *testing.T, b []byte, dotGit bool) {
		prefix := ""
		if dotGit {
			prefix = "gitdir: "
		}
		path, err := parseLink(b, prefix)
		if err != nil {
			if path != "" {
				t.Fatalf("path %q next to an error", path)
			}
			return
		}
		if path == "" || strings.ContainsAny(path, "\x00\r\n") {
			t.Fatalf("path %q from %q", path, b)
		}
		if rest, ok := strings.CutPrefix(string(b), prefix+path); !ok || strings.Trim(rest, "\r\n") != "" {
			t.Fatalf("path %q is not the line in %q", path, b)
		}
	})
}
