// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package fs9p

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
)

const (
	defaultUID    p9.UID       = 1000
	defaultGID    p9.GID       = 1000
	v9fsMagic     uint32       = 0x01021997
	openTruncFlag p9.OpenFlags = 0x200 // Linux O_TRUNC on 9P2000.L wire
)

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {},
	"COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {},
	"LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// ValidateEntryName rejects path separators, traversal components, NUL, colon
// (NTFS ADS/drive prefix), trailing spaces/dots, and Windows reserved device names.
func ValidateEntryName(name string) error {
	if name == "" || name == "." || name == ".." {
		return linux.EINVAL
	}
	if strings.ContainsAny(name, `/\:`+"\x00") {
		return linux.EINVAL
	}
	last := name[len(name)-1]
	if last == ' ' || last == '.' {
		return linux.EINVAL
	}
	base := name
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	if _, bad := windowsReservedNames[strings.ToUpper(base)]; bad {
		return linux.EINVAL
	}
	return nil
}

// symlinkEscapesRoot reports whether a symlink target placed inside dirRel
// (relative to the root, "." for root) is absolute or escapes above the root.
func symlinkEscapesRoot(dirRel, target string) bool {
	if target == "" {
		return true
	}
	if strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) || strings.Contains(target, ":") {
		return true
	}
	norm := strings.ReplaceAll(target, `\`, "/")
	base := ""
	if dirRel != "" && dirRel != "." {
		base = dirRel
	}
	cleaned := path.Clean("/" + path.Join(base, norm))
	// Check step-by-step depth so intermediate ".." escaping above root is caught too.
	depth := 0
	if base != "" {
		for _, p := range strings.Split(base, "/") {
			if p != "" && p != "." {
				depth++
			}
		}
	}
	for _, seg := range strings.Split(norm, "/") {
		switch seg {
		case "", ".":
		case "..":
			depth--
			if depth < 0 {
				return true
			}
		default:
			depth++
		}
	}
	return strings.HasPrefix(cleaned, "/..")
}

// RootFS implements ExportBackend (p9.Attacher + Close) backed strictly by Go 1.26 *os.Root.
type RootFS struct {
	hostDir  string
	root     *os.Root
	readOnly bool

	qidMu   sync.Mutex
	nextQID uint64
	qids    map[string]uint64

	closed atomic.Bool
}

// NewRootFS opens hostDir via os.OpenRoot for OS-enforced sandboxed 9P access.
func NewRootFS(hostDir string, readOnly bool) (*RootFS, error) {
	abs, err := filepath.Abs(hostDir)
	if err != nil {
		return nil, fmt.Errorf("fs9p: abs %s: %w", hostDir, err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("fs9p: stat %s: %w", abs, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("fs9p: %s is not a directory", abs)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("fs9p: os.OpenRoot(%s): %w", abs, err)
	}
	return &RootFS{
		hostDir:  abs,
		root:     root,
		readOnly: readOnly,
		nextQID:  1,
		qids:     map[string]uint64{".": 1},
	}, nil
}

// Attach returns a fresh p9.File pointing to the sandboxed root directory.
func (r *RootFS) Attach() (p9.File, error) {
	if r.closed.Load() {
		return nil, linux.EIO
	}
	return &rootFile{
		rfs:     r,
		relPath: ".",
	}, nil
}

// Close closes the underlying os.Root handle. Idempotent.
func (r *RootFS) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	return r.root.Close()
}

func (r *RootFS) qidPath(rel string) uint64 {
	if rel == "" {
		rel = "."
	}
	r.qidMu.Lock()
	defer r.qidMu.Unlock()
	if id, ok := r.qids[rel]; ok {
		return id
	}
	r.nextQID++
	id := r.nextQID
	r.qids[rel] = id
	return id
}

func (r *RootFS) moveQID(oldRel, newRel string) {
	r.qidMu.Lock()
	defer r.qidMu.Unlock()
	if id, ok := r.qids[oldRel]; ok {
		delete(r.qids, oldRel)
		r.qids[newRel] = id
	}
}

func joinRel(parent, name string) string {
	if parent == "" || parent == "." {
		return name
	}
	return parent + "/" + name
}

func qidFromInfo(qidPath uint64, fi fs.FileInfo) p9.QID {
	var qtype p9.QIDType
	mode := fi.Mode()
	switch {
	case mode&fs.ModeSymlink != 0:
		qtype = p9.TypeSymlink
	case mode.IsDir():
		qtype = p9.TypeDir
	default:
		qtype = p9.TypeRegular
	}
	return p9.QID{
		Type:    qtype,
		Version: uint32(fi.ModTime().UnixNano() & 0xffffffff),
		Path:    qidPath,
	}
}

func fileModeFromInfo(fi fs.FileInfo) p9.FileMode {
	m := fi.Mode()
	perm := p9.FileMode(m.Perm())
	switch {
	case m&fs.ModeSymlink != 0:
		return p9.ModeSymlink | 0o777
	case m.IsDir():
		if perm == 0 {
			perm = 0o755
		}
		return p9.ModeDirectory | perm
	default:
		if perm == 0 {
			perm = 0o644
		}
		return p9.ModeRegular | perm
	}
}

func attrFromInfo(fi fs.FileInfo) p9.Attr {
	mt := fi.ModTime()
	sz := uint64(fi.Size())
	nlink := uint64(1)
	if fi.IsDir() {
		nlink = 2
	}
	return p9.Attr{
		Mode:             fileModeFromInfo(fi),
		UID:              defaultUID,
		GID:              defaultGID,
		NLink:            p9.NLink(nlink),
		Size:             sz,
		BlockSize:        4096,
		Blocks:           (sz + 511) / 512,
		ATimeSeconds:     uint64(mt.Unix()),
		ATimeNanoSeconds: uint64(mt.Nanosecond()),
		MTimeSeconds:     uint64(mt.Unix()),
		MTimeNanoSeconds: uint64(mt.Nanosecond()),
		CTimeSeconds:     uint64(mt.Unix()),
		CTimeNanoSeconds: uint64(mt.Nanosecond()),
	}
}

func mapOSError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(linux.Errno); ok {
		return err
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrNotExist) {
		return linux.ENOENT
	}
	if errors.Is(err, os.ErrExist) || errors.Is(err, fs.ErrExist) {
		return linux.EEXIST
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, fs.ErrPermission) {
		return linux.EACCES
	}
	if errors.Is(err, fs.ErrInvalid) {
		return linux.EINVAL
	}
	// os.Root escape error message check
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "escapes from parent") || strings.Contains(msg, "outside") {
		return linux.EACCES
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case 2, 3: // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
			return linux.ENOENT
		case 5: // ERROR_ACCESS_DENIED
			return linux.EACCES
		case 80, 183: // ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
			return linux.EEXIST
		case 145: // ERROR_DIR_NOT_EMPTY
			return linux.ENOTEMPTY
		case 267: // ERROR_DIRECTORY
			return linux.ENOTDIR
		case 1314: // ERROR_PRIVILEGE_NOT_HELD (Windows symlink privilege)
			return linux.EPERM
		}
	}
	return linux.EIO
}

// rootFile implements p9.File over *os.Root.
type rootFile struct {
	p9.DefaultWalkGetAttr

	rfs     *RootFS
	mu      sync.Mutex
	relPath string
	file    *os.File
	isDir   bool
	dirEnts []p9.Dirent
}

func (f *rootFile) path() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.relPath
}

func (f *rootFile) Walk(names []string) ([]p9.QID, p9.File, error) {
	cur := f.path()
	if len(names) == 0 {
		fi, err := f.rfs.root.Lstat(cur)
		if err != nil {
			return nil, nil, mapOSError(err)
		}
		nf := &rootFile{rfs: f.rfs, relPath: cur}
		_ = fi
		return nil, nf, nil
	}

	qids := make([]p9.QID, 0, len(names))
	for _, name := range names {
		if err := ValidateEntryName(name); err != nil {
			if len(qids) == 0 {
				return nil, nil, err
			}
			return qids, nil, nil
		}
		next := joinRel(cur, name)
		fi, err := f.rfs.root.Lstat(next)
		if err != nil {
			if len(qids) == 0 {
				return nil, nil, mapOSError(err)
			}
			return qids, nil, nil
		}
		qids = append(qids, qidFromInfo(f.rfs.qidPath(next), fi))
		cur = next
	}
	return qids, &rootFile{rfs: f.rfs, relPath: cur}, nil
}

func (f *rootFile) StatFS() (p9.FSStat, error) {
	return p9.FSStat{
		Type:            v9fsMagic,
		BlockSize:       4096,
		Blocks:          1 << 20,
		BlocksFree:      1 << 19,
		BlocksAvailable: 1 << 19,
		Files:           1 << 20,
		FilesFree:       1 << 19,
		NameLength:      255,
	}, nil
}

func (f *rootFile) GetAttr(req p9.AttrMask) (p9.QID, p9.AttrMask, p9.Attr, error) {
	p := f.path()
	fi, err := f.rfs.root.Lstat(p)
	if err != nil {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, mapOSError(err)
	}
	qid := qidFromInfo(f.rfs.qidPath(p), fi)
	attr := attrFromInfo(fi)
	valid := p9.AttrMask{
		Mode:   true,
		NLink:  true,
		UID:    true,
		GID:    true,
		RDev:   true,
		ATime:  true,
		MTime:  true,
		CTime:  true,
		INo:    true,
		Size:   true,
		Blocks: true,
	}
	_ = req
	return qid, valid, attr, nil
}

func (f *rootFile) SetAttr(valid p9.SetAttrMask, attr p9.SetAttr) error {
	if f.rfs.readOnly {
		return linux.EROFS
	}
	p := f.path()
	if valid.Size {
		f.mu.Lock()
		fh := f.file
		f.mu.Unlock()
		if fh != nil {
			if err := fh.Truncate(int64(attr.Size)); err != nil {
				return mapOSError(err)
			}
		} else {
			of, err := f.rfs.root.OpenFile(p, os.O_WRONLY, 0)
			if err != nil {
				return mapOSError(err)
			}
			err = of.Truncate(int64(attr.Size))
			_ = of.Close()
			if err != nil {
				return mapOSError(err)
			}
		}
	}
	if valid.Permissions {
		_ = f.rfs.root.Chmod(p, fs.FileMode(attr.Permissions)&fs.ModePerm)
	}
	if valid.ATime || valid.MTime {
		fi, err := f.rfs.root.Lstat(p)
		if err != nil {
			return mapOSError(err)
		}
		at := fi.ModTime()
		mt := fi.ModTime()
		now := time.Now()
		if valid.ATime {
			if valid.ATimeNotSystemTime {
				at = time.Unix(int64(attr.ATimeSeconds), int64(attr.ATimeNanoSeconds))
			} else {
				at = now
			}
		}
		if valid.MTime {
			if valid.MTimeNotSystemTime {
				mt = time.Unix(int64(attr.MTimeSeconds), int64(attr.MTimeNanoSeconds))
			} else {
				mt = now
			}
		}
		if err := f.rfs.root.Chtimes(p, at, mt); err != nil {
			return mapOSError(err)
		}
	}
	return nil
}

func (f *rootFile) Open(mode p9.OpenFlags) (p9.QID, uint32, error) {
	access := mode & p9.OpenFlagsModeMask
	wantsWrite := access == p9.WriteOnly || access == p9.ReadWrite || (mode&openTruncFlag != 0)
	if f.rfs.readOnly && wantsWrite {
		return p9.QID{}, 0, linux.EROFS
	}

	p := f.path()
	fi, err := f.rfs.root.Lstat(p)
	if err != nil {
		return p9.QID{}, 0, mapOSError(err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		// Re-check via Stat inside os.Root (os.Root blocks escaping symlinks!).
		fi, err = f.rfs.root.Stat(p)
		if err != nil {
			return p9.QID{}, 0, mapOSError(err)
		}
	}

	qid := qidFromInfo(f.rfs.qidPath(p), fi)
	if fi.IsDir() {
		if wantsWrite {
			return p9.QID{}, 0, linux.EISDIR
		}
		f.mu.Lock()
		f.isDir = true
		f.mu.Unlock()
		return qid, 0, nil
	}

	var osFlags int
	switch access {
	case p9.ReadOnly:
		osFlags = os.O_RDONLY
	case p9.WriteOnly:
		osFlags = os.O_WRONLY
	case p9.ReadWrite:
		osFlags = os.O_RDWR
	default:
		osFlags = os.O_RDONLY
	}
	if mode&openTruncFlag != 0 {
		osFlags |= os.O_TRUNC
	}

	fh, err := f.rfs.root.OpenFile(p, osFlags, 0)
	if err != nil {
		return p9.QID{}, 0, mapOSError(err)
	}
	f.mu.Lock()
	if f.file != nil {
		_ = f.file.Close()
	}
	f.file = fh
	f.isDir = false
	f.mu.Unlock()
	return qid, 0, nil
}

func (f *rootFile) ReadAt(p []byte, offset int64) (int, error) {
	f.mu.Lock()
	fh := f.file
	isDir := f.isDir
	f.mu.Unlock()
	if isDir {
		return 0, linux.EISDIR
	}
	if fh == nil {
		return 0, linux.EBADF
	}
	n, err := fh.ReadAt(p, offset)
	if err == io.EOF {
		return n, io.EOF
	}
	if err != nil {
		return n, mapOSError(err)
	}
	return n, nil
}

func (f *rootFile) WriteAt(p []byte, offset int64) (int, error) {
	if f.rfs.readOnly {
		return 0, linux.EROFS
	}
	f.mu.Lock()
	fh := f.file
	isDir := f.isDir
	f.mu.Unlock()
	if isDir {
		return 0, linux.EISDIR
	}
	if fh == nil {
		return 0, linux.EBADF
	}
	n, err := fh.WriteAt(p, offset)
	if err != nil {
		return n, mapOSError(err)
	}
	return n, nil
}

func (f *rootFile) FSync() error {
	f.mu.Lock()
	fh := f.file
	isDir := f.isDir
	f.mu.Unlock()
	if isDir {
		return nil
	}
	if fh == nil {
		return linux.EBADF
	}
	return mapOSError(fh.Sync())
}

func (f *rootFile) Create(name string, flags p9.OpenFlags, permissions p9.FileMode, uid p9.UID, gid p9.GID) (p9.File, p9.QID, uint32, error) {
	if f.rfs.readOnly {
		return nil, p9.QID{}, 0, linux.EROFS
	}
	if err := ValidateEntryName(name); err != nil {
		return nil, p9.QID{}, 0, err
	}
	childRel := joinRel(f.path(), name)

	var osFlags int
	switch flags & p9.OpenFlagsModeMask {
	case p9.ReadOnly:
		osFlags = os.O_RDONLY
	case p9.WriteOnly:
		osFlags = os.O_WRONLY
	default:
		osFlags = os.O_RDWR
	}
	osFlags |= os.O_CREATE
	if flags&openTruncFlag != 0 {
		osFlags |= os.O_TRUNC
	}

	perm := fs.FileMode(permissions) & fs.ModePerm
	if perm == 0 {
		perm = 0o644
	}
	fh, err := f.rfs.root.OpenFile(childRel, osFlags, perm)
	if err != nil {
		return nil, p9.QID{}, 0, mapOSError(err)
	}
	fi, err := fh.Stat()
	if err != nil {
		_ = fh.Close()
		return nil, p9.QID{}, 0, mapOSError(err)
	}
	qid := qidFromInfo(f.rfs.qidPath(childRel), fi)
	child := &rootFile{
		rfs:     f.rfs,
		relPath: childRel,
		file:    fh,
	}
	return child, qid, 0, nil
}

func (f *rootFile) Mkdir(name string, permissions p9.FileMode, uid p9.UID, gid p9.GID) (p9.QID, error) {
	if f.rfs.readOnly {
		return p9.QID{}, linux.EROFS
	}
	if err := ValidateEntryName(name); err != nil {
		return p9.QID{}, err
	}
	childRel := joinRel(f.path(), name)
	perm := fs.FileMode(permissions) & fs.ModePerm
	if perm == 0 {
		perm = 0o755
	}
	if err := f.rfs.root.Mkdir(childRel, perm); err != nil {
		return p9.QID{}, mapOSError(err)
	}
	fi, err := f.rfs.root.Lstat(childRel)
	if err != nil {
		return p9.QID{}, mapOSError(err)
	}
	return qidFromInfo(f.rfs.qidPath(childRel), fi), nil
}

func (f *rootFile) Symlink(oldName string, newName string, uid p9.UID, gid p9.GID) (p9.QID, error) {
	if f.rfs.readOnly {
		return p9.QID{}, linux.EROFS
	}
	if err := ValidateEntryName(newName); err != nil {
		return p9.QID{}, err
	}
	dirRel := f.path()
	if symlinkEscapesRoot(dirRel, oldName) {
		return p9.QID{}, linux.EPERM
	}
	childRel := joinRel(dirRel, newName)
	if err := f.rfs.root.Symlink(oldName, childRel); err != nil {
		return p9.QID{}, mapOSError(err)
	}
	fi, err := f.rfs.root.Lstat(childRel)
	if err != nil {
		return p9.QID{}, mapOSError(err)
	}
	return qidFromInfo(f.rfs.qidPath(childRel), fi), nil
}

func (f *rootFile) Readlink() (string, error) {
	p := f.path()
	target, err := f.rfs.root.Readlink(p)
	if err != nil {
		return "", mapOSError(err)
	}
	dirRel := path.Dir(p)
	if symlinkEscapesRoot(dirRel, target) {
		return "", linux.EPERM
	}
	return target, nil
}

func (f *rootFile) Link(target p9.File, newName string) error {
	if f.rfs.readOnly {
		return linux.EROFS
	}
	if err := ValidateEntryName(newName); err != nil {
		return err
	}
	tf, ok := target.(*rootFile)
	if !ok || tf.rfs != f.rfs {
		return linux.EXDEV
	}
	return mapOSError(f.rfs.root.Link(tf.path(), joinRel(f.path(), newName)))
}

func (f *rootFile) Mknod(name string, mode p9.FileMode, major uint32, minor uint32, uid p9.UID, gid p9.GID) (p9.QID, error) {
	if f.rfs.readOnly {
		return p9.QID{}, linux.EROFS
	}
	return p9.QID{}, linux.EPERM
}

func (f *rootFile) Rename(newDir p9.File, newName string) error {
	return linux.ENOSYS
}

func (f *rootFile) RenameAt(oldName string, newDir p9.File, newName string) error {
	if f.rfs.readOnly {
		return linux.EROFS
	}
	if err := ValidateEntryName(oldName); err != nil {
		return err
	}
	if err := ValidateEntryName(newName); err != nil {
		return err
	}
	nd, ok := newDir.(*rootFile)
	if !ok || nd.rfs != f.rfs {
		return linux.EXDEV
	}
	oldRel := joinRel(f.path(), oldName)
	newRel := joinRel(nd.path(), newName)
	if err := f.rfs.root.Rename(oldRel, newRel); err != nil {
		return mapOSError(err)
	}
	f.rfs.moveQID(oldRel, newRel)
	return nil
}

func (f *rootFile) Renamed(newDir p9.File, newName string) {
	nd, ok := newDir.(*rootFile)
	if !ok {
		return
	}
	f.mu.Lock()
	f.relPath = joinRel(nd.path(), newName)
	f.mu.Unlock()
}

func (f *rootFile) UnlinkAt(name string, flags uint32) error {
	if f.rfs.readOnly {
		return linux.EROFS
	}
	if err := ValidateEntryName(name); err != nil {
		return err
	}
	childRel := joinRel(f.path(), name)
	const atRemoveDir = 0x200
	fi, err := f.rfs.root.Lstat(childRel)
	if err != nil {
		return mapOSError(err)
	}
	if flags&atRemoveDir != 0 && !fi.IsDir() {
		return linux.ENOTDIR
	}
	if flags&atRemoveDir == 0 && fi.IsDir() {
		return linux.EISDIR
	}
	return mapOSError(f.rfs.root.Remove(childRel))
}

func (f *rootFile) Readdir(offset uint64, count uint32) (p9.Dirents, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.isDir {
		return nil, linux.ENOTDIR
	}

	if offset == 0 || f.dirEnts == nil {
		dirFile, err := f.rfs.root.Open(f.relPath)
		if err != nil {
			return nil, mapOSError(err)
		}
		entries, err := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if err != nil {
			return nil, mapOSError(err)
		}

		var out []p9.Dirent
		var idx uint64 = 1
		// Synthesize "." and ".." entries for Linux v9fs readdir compatibility.
		if fi, err := f.rfs.root.Lstat(f.relPath); err == nil {
			out = append(out, p9.Dirent{
				QID:    qidFromInfo(f.rfs.qidPath(f.relPath), fi),
				Type:   p9.TypeDir,
				Offset: idx,
				Name:   ".",
			})
			idx++
			parentRel := path.Dir(f.relPath)
			if parentRel == "" {
				parentRel = "."
			}
			out = append(out, p9.Dirent{
				QID:    qidFromInfo(f.rfs.qidPath(parentRel), fi),
				Type:   p9.TypeDir,
				Offset: idx,
				Name:   "..",
			})
			idx++
		}

		for _, de := range entries {
			name := de.Name()
			if ValidateEntryName(name) != nil {
				continue
			}
			childRel := joinRel(f.relPath, name)
			fi, err := f.rfs.root.Lstat(childRel)
			if err != nil {
				continue
			}
			qid := qidFromInfo(f.rfs.qidPath(childRel), fi)
			out = append(out, p9.Dirent{
				QID:    qid,
				Type:   qid.Type,
				Offset: idx,
				Name:   name,
			})
			idx++
		}
		f.dirEnts = out
	}

	if int(offset) >= len(f.dirEnts) {
		return nil, io.EOF
	}
	remaining := f.dirEnts[offset:]
	var res p9.Dirents
	var used uint32
	for _, d := range remaining {
		// 9P dirent wire size: 13 (qid) + 8 (offset) + 1 (type) + 2 (name len) + len(name)
		sz := uint32(24 + len(d.Name))
		if count > 0 && len(res) > 0 && used+sz > count {
			break
		}
		res = append(res, d)
		used += sz
	}
	return res, nil
}

func (f *rootFile) Lock(pid int, locktype p9.LockType, flags p9.LockFlags, start, length uint64, client string) (p9.LockStatus, error) {
	return p9.LockStatusOK, nil
}

func (f *rootFile) SetXattr(attr string, data []byte, flags p9.XattrFlags) error {
	if f.rfs.readOnly {
		return linux.EROFS
	}
	return linux.EOPNOTSUPP
}

func (f *rootFile) GetXattr(attr string) ([]byte, error) {
	return nil, linux.ENODATA
}

func (f *rootFile) ListXattrs() ([]string, error) {
	return nil, nil
}

func (f *rootFile) RemoveXattr(attr string) error {
	if f.rfs.readOnly {
		return linux.EROFS
	}
	return linux.EOPNOTSUPP
}

func (f *rootFile) Close() error {
	f.mu.Lock()
	fh := f.file
	f.file = nil
	f.dirEnts = nil
	f.mu.Unlock()
	if fh != nil {
		return fh.Close()
	}
	return nil
}
