// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// Each launch has its own directory. Atomically updated PID and name links
// let a follower keep reading the original launch after a name is reused.
func logsDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "unkernel", "undocker", "logs"), nil
}

type outputFiles struct {
	dir       string
	streams   [2]*os.File
	index     *os.File
	published bool
}

func (o *outputFiles) close() {
	for _, f := range o.streams {
		if f != nil {
			f.Close()
		}
	}
	if o.index != nil {
		o.index.Close()
	}
	if o.dir != "" && !o.published {
		os.RemoveAll(o.dir)
	}
}

func (o *outputFiles) publish(name string) error {
	if o.dir == "" {
		return nil
	}
	for _, id := range []string{strconv.Itoa(os.Getpid()), name} {
		if id == "" {
			continue
		}
		tmp := filepath.Join(o.dir, "link")
		if err := os.Symlink(filepath.Base(o.dir), tmp); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(filepath.Dir(o.dir), id)); err != nil {
			return err
		}
	}
	o.published = true
	return nil
}

func (o *options) openOutput(detached bool) (out *outputFiles, err error) {
	logs := new(outputFiles)
	defer func() {
		if err != nil {
			logs.close()
		}
	}()
	if detached {
		base, e := logsDir()
		if e != nil {
			return nil, e
		}
		if err = os.MkdirAll(base, 0700); err != nil {
			return nil, err
		}
		st, e := os.Lstat(base)
		if e != nil {
			return nil, e
		}
		if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("%s must be private (0700)", base)
		}
		logs.dir, err = os.MkdirTemp(base, ".run-")
		if err != nil {
			return nil, err
		}
		logs.index, err = os.OpenFile(filepath.Join(logs.dir, "index"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if err = unix.Flock(int(logs.index.Fd()), unix.LOCK_EX); err != nil {
			return nil, err
		}
	}
	o.cfg.Stdout, o.cfg.Stderr = os.Stdout, os.Stderr
	var paths [2]string
	for i, path := range []string{o.stdout, o.stderr} {
		if path == "" {
			if !detached {
				continue
			}
			path = filepath.Join(logs.dir, []string{"stdout.log", "stderr.log"}[i])
		}
		path, err = filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if e != nil {
			return nil, e
		}
		logs.streams[i] = f
		var dst io.Writer = f
		if detached {
			st, e := f.Stat()
			if e != nil {
				return nil, e
			}
			if st.Mode().IsRegular() {
				paths[i] = path
				dst = logWriter{f, logs.index, byte(i)}
			}
		}
		if i == 0 {
			o.cfg.Stdout = dst
		} else {
			o.cfg.Stderr = dst
		}
	}
	if detached {
		data, e := json.Marshal(paths)
		if e != nil {
			return nil, e
		}
		if err = os.WriteFile(filepath.Join(logs.dir, "paths.json"), data, 0600); err != nil {
			return nil, err
		}
	}
	return logs, nil
}

// kwtty delivers both streams serially. Index the actual byte ranges, not
// copies of the output. This preserves order and excludes old custom log data.
type logWriter struct {
	file, index *os.File
	stream      byte
}

const recordSize = 13

func (w logWriter) Write(p []byte) (int, error) {
	n, err := w.file.Write(p)
	if err != nil || n == 0 {
		return n, err
	}
	end, err := w.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return n, err
	}
	var rec [recordSize]byte
	rec[0] = w.stream
	binary.LittleEndian.PutUint64(rec[1:], uint64(end-int64(n)))
	binary.LittleEndian.PutUint32(rec[9:], uint32(n))
	_, err = w.index.Write(rec[:])
	return n, err
}

type logReader struct {
	outputFiles
	buf []byte
}

func (l *logReader) chunk(offset int64) (byte, []byte, error) {
	var rec [recordSize]byte
	if _, err := l.index.ReadAt(rec[:], offset); err != nil {
		return 0, nil, err
	}
	stream := rec[0]
	pos := int64(binary.LittleEndian.Uint64(rec[1:]))
	size := int(binary.LittleEndian.Uint32(rec[9:]))
	if stream > 1 || l.streams[stream] == nil || size > 1<<20 || pos < 0 {
		return 0, nil, errors.New("invalid log index")
	}
	if cap(l.buf) < size {
		l.buf = make([]byte, size)
	}
	data := l.buf[:size]
	_, err := l.streams[stream].ReadAt(data, pos)
	return stream, data, err
}

// Walk backwards by frame until the last N lines, including an unterminated
// final line. Read at most one frame into memory at a time.
func (l *logReader) tail(end int64, lines int) (int64, int, error) {
	if lines < 0 {
		return 0, 0, nil
	}
	if lines == 0 {
		return end, 0, nil
	}
	for off := end - recordSize; off >= 0; off -= recordSize {
		_, data, err := l.chunk(off)
		if err != nil {
			return 0, 0, err
		}
		for i := len(data) - 1; i >= 0; i-- {
			if data[i] == '\n' && !(off == end-recordSize && i == len(data)-1) {
				lines--
				if lines == 0 {
					return off, i + 1, nil
				}
			}
		}
	}
	return 0, 0, nil
}

func showLogs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("undocker logs", flag.ContinueOnError)
	follow := fs.Bool("follow", false, "stream new output until the instance exits")
	fs.BoolVar(follow, "f", false, "alias for --follow")
	lines := fs.Int("tail", -1, "show the last N lines (-1 for all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id := fs.Arg(0)
	if fs.NArg() != 1 || !validName.MatchString(id) || *lines < -1 {
		return errors.New(usage)
	}
	base, err := logsDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(base, id)
	if info, e := inspect(ctx, id); e == nil {
		if info.LogDir == "" {
			return fmt.Errorf("%s is a foreground instance without captured logs", id)
		}
		dir = info.LogDir
	}
	// Resolve the alias just once so index and stream files always agree.
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("no logs for %q: %w", id, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "paths.json"))
	if err != nil {
		return err
	}
	var paths [2]string
	if err = json.Unmarshal(data, &paths); err != nil {
		return err
	}
	l := logReader{}
	defer l.close()
	l.index, err = os.Open(filepath.Join(dir, "index"))
	if err != nil {
		return err
	}
	for i, path := range paths {
		if path != "" {
			l.streams[i], err = os.Open(path)
			if err != nil {
				return err
			}
		}
	}
	var pos int64
	var skip int
	first := true
	for {
		done := !*follow
		if !done {
			err := unix.Flock(int(l.index.Fd()), unix.LOCK_SH|unix.LOCK_NB)
			if err != nil && !errors.Is(err, unix.EWOULDBLOCK) {
				return err
			}
			done = err == nil
		}
		stat, err := l.index.Stat()
		if err != nil {
			return err
		}
		end := stat.Size() / recordSize * recordSize
		if first {
			pos, skip, err = l.tail(end, *lines)
			if err != nil {
				return err
			}
			first = false
		}
		for pos < end {
			stream, data, err := l.chunk(pos)
			if err != nil {
				return err
			}
			dst := os.Stdout
			if stream == 1 {
				dst = os.Stderr
			}
			if _, err = dst.Write(data[skip:]); err != nil {
				return err
			}
			pos += recordSize
			skip = 0
		}
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(100 * time.Millisecond):
		}
	}
}
