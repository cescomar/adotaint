// Package source reads repository files under a root, and only there (SPEC §5): every
// path is cleaned and checked before any I/O, every directory between the root and the
// file must be a real directory (no symlink, junction or other reparse point), the file
// must be a regular file whose name matches exactly (Git paths are case-sensitive, Windows
// and macOS file systems usually are not), and size limits apply before content is read.
package source

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// Reason codes produced here (the engine's catalog holds the same strings).
const (
	ReasonPathOutsideRoot  = "PathOutsideRoot"
	ReasonLinkNotFollowed  = "LinkNotFollowed"
	ReasonTemplateNotFound = "TemplateNotFound"
	ReasonUnreadable       = "Unreadable"
	ReasonLimitFileSize    = "LimitFileSize"
	ReasonLimitTotalBytes  = "LimitTotalBytes"
)

// Root is a scanned checkout. It is not safe for concurrent use.
type Root struct {
	dir          string
	bytesPerFile int64
	totalBytes   int64
	read         *int64              // bytes read in this run, shared with Sibling roots (one totalBytes budget)
	names        map[string][]string // directory -> exact entry names
}

// Open resolves dir once. The root itself is chosen by the operator and may be reached
// through a link; everything below it is checked.
func Open(dir string, bytesPerFile, totalBytes int64) (*Root, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("not a directory")
	}
	return &Root{dir: abs, bytesPerFile: bytesPerFile, totalBytes: totalBytes, read: new(int64), names: map[string][]string{}}, nil
}

// Sibling opens another checkout (a mapped repository) with the same limits and the same
// totalBytes budget: one budget per run, whatever the number of roots (SPEC §5.2).
func (r *Root) Sibling(dir string) (*Root, error) {
	s, err := Open(dir, r.bytesPerFile, r.totalBytes)
	if err != nil {
		return nil, err
	}
	s.read = r.read
	return s, nil
}

// Label is the root directory's name, never its absolute path (SPEC §10.3).
func (r *Root) Label() string { return filepath.Base(r.dir) }

// windowsDevices are names Windows resolves to devices in any directory, with any extension.
var windowsDevices = []string{"con", "prn", "aux", "nul", "conin$", "conout$",
	"com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
	"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"}

// Clean turns a repository path ('/' separated, relative to the root) into its canonical
// form, or reports PathOutsideRoot. Rejected: empty, absolute, leaving the root after
// cleaning, backslashes, ':' (drive letters, alternate data streams), NUL, invalid UTF-8,
// Windows device names, segments ending with '.' or ' ' (Windows strips them), and .git.
// An internal '..' that stays inside the root is fine.
func Clean(p string) (string, string) {
	if p == "" || !utf8.ValidString(p) || strings.ContainsAny(p, "\\:\x00") || strings.HasPrefix(p, "/") {
		return "", ReasonPathOutsideRoot
	}
	c := path.Clean(p)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", ReasonPathOutsideRoot
	}
	for _, seg := range strings.Split(c, "/") {
		lower := strings.ToLower(seg)
		base, _, _ := strings.Cut(lower, ".")
		if lower == ".git" || slices.Contains(windowsDevices, strings.TrimRight(base, " ")) ||
			strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", ReasonPathOutsideRoot
		}
	}
	return c, ""
}

// Read returns the content of a repository file, or a reason code.
func (r *Root) Read(p string) ([]byte, string) {
	rel, reason := Clean(p)
	if reason != "" {
		return nil, reason
	}
	segs := strings.Split(rel, "/")
	dir := r.dir
	for i, seg := range segs {
		if reason := r.exactName(dir, seg); reason != "" {
			return nil, reason
		}
		full := filepath.Join(dir, seg)
		info, err := os.Lstat(full)
		if err != nil {
			return nil, ReasonTemplateNotFound
		}
		last := i == len(segs)-1
		switch {
		case info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0:
			return nil, ReasonLinkNotFollowed
		case last && !info.Mode().IsRegular(), !last && !info.IsDir():
			return nil, ReasonTemplateNotFound
		case last && info.Size() > r.bytesPerFile:
			return nil, ReasonLimitFileSize
		case last && *r.read+info.Size() > r.totalBytes:
			return nil, ReasonLimitTotalBytes
		}
		dir = full
	}
	// ponytail: the checks above and the open below are not atomic; a process racing on the
	// same machine could swap a component for a link in between. The scanned files come from
	// a checkout, not from a concurrent writer; use openat2/RESOLVE_BENEATH if that changes.
	f, err := os.Open(dir)
	if err != nil {
		return nil, ReasonUnreadable
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, r.bytesPerFile+1))
	switch {
	case err != nil:
		return nil, ReasonUnreadable
	case int64(len(data)) > r.bytesPerFile:
		return nil, ReasonLimitFileSize
	case *r.read+int64(len(data)) > r.totalBytes:
		return nil, ReasonLimitTotalBytes
	}
	*r.read += int64(len(data))
	return data, ""
}

// exactName requires seg to be an entry of dir with exactly this spelling.
func (r *Root) exactName(dir, seg string) string {
	names, ok := r.names[dir]
	if !ok {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return ReasonUnreadable
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		r.names[dir] = names
	}
	if !slices.Contains(names, seg) {
		return ReasonTemplateNotFound
	}
	return ""
}

// Discover lists the *.yml and *.yaml regular files under the root, sorted, skipping .git,
// links and directories named in exclude. incomplete is true when part of the tree could not
// be listed: a pipeline may be missing.
func (r *Root) Discover(exclude []string) (files []string, incomplete bool) {
	err := filepath.WalkDir(r.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			incomplete = true
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == r.dir {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if strings.EqualFold(name, ".git") || slices.Contains(exclude, name) {
				return fs.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(path.Ext(name))
		if !d.Type().IsRegular() || (ext != ".yml" && ext != ".yaml") {
			return nil
		}
		rel, err := filepath.Rel(r.dir, p)
		if err != nil {
			incomplete = true
			return nil
		}
		rel = filepath.ToSlash(rel)
		if _, reason := Clean(rel); reason != "" {
			incomplete = true // a name Azure Pipelines can reference on Linux, but this reader refuses
			return nil
		}
		files = append(files, rel)
		return nil
	})
	if err != nil {
		incomplete = true
	}
	slices.Sort(files)
	return files, incomplete
}
