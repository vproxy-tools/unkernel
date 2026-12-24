// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package disk

import (
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"unkernel-host/internal/abi"
	"unkernel-host/internal/runtime"
)

// Block request opcodes matching drivers/block/kwblk.c.
const (
	opRead        uint32 = 0
	opWrite       uint32 = 1
	opFlush       uint32 = 2
	opDiscard     uint32 = 3
	opWriteZeroes uint32 = 4
)

// Block device capability flags matching drivers/block/kwblk.c.
const (
	FlagReadOnly    uint32 = 1
	FlagFlush       uint32 = 2
	FlagDiscard     uint32 = 4
	FlagWriteZeroes uint32 = 8
)

const (
	MaxDevices = 16
	reqStatus  = 28
	reqSegs    = 32
)

// BlockDevice represents a sector-addressed block backend attached as /dev/wdX.
type BlockDevice interface {
	Size() uint64
	BlockSize() uint32
	Flags() uint32
	ReadOnly() bool
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Flush() error
	FlushSeq() uint64
	Close() error
}

// FileDisk implements BlockDevice backed by an os.File using ReadAt/WriteAt/Sync.
type FileDisk struct {
	path     string
	file     *os.File
	size     uint64
	readOnly bool
	flags    uint32
	flushSeq atomic.Uint64
	closeMu  sync.Once
}

// OpenFileDisk opens an existing disk image file as a BlockDevice.
func OpenFileDisk(path string, readOnly bool) (*FileDisk, error) {
	flag := os.O_RDWR
	if readOnly {
		flag = os.O_RDONLY
	}
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return nil, fmt.Errorf("open disk %s: %w", path, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat disk %s: %w", path, err)
	}
	size := uint64(st.Size()) &^ 511
	flags := FlagFlush
	if readOnly {
		flags |= FlagReadOnly
	}
	return &FileDisk{
		path:     path,
		file:     f,
		size:     size,
		readOnly: readOnly,
		flags:    flags,
	}, nil
}

func (d *FileDisk) Path() string      { return d.path }
func (d *FileDisk) Size() uint64      { return d.size }
func (d *FileDisk) BlockSize() uint32 { return 512 }
func (d *FileDisk) Flags() uint32     { return d.flags }
func (d *FileDisk) ReadOnly() bool    { return d.readOnly }
func (d *FileDisk) FlushSeq() uint64  { return d.flushSeq.Load() }

func (d *FileDisk) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) {
		n, err := d.file.ReadAt(p[done:], off+int64(done))
		done += n
		if err == io.EOF {
			clear(p[done:])
			return len(p), nil
		}
		if err != nil {
			return done, err
		}
		if n == 0 {
			clear(p[done:])
			return len(p), nil
		}
	}
	return done, nil
}

func (d *FileDisk) WriteAt(p []byte, off int64) (int, error) {
	if d.readOnly {
		return 0, errors.New("read-only disk")
	}
	done := 0
	for done < len(p) {
		n, err := d.file.WriteAt(p[done:], off+int64(done))
		done += n
		if err != nil {
			return done, err
		}
		if n == 0 {
			return done, io.ErrShortWrite
		}
	}
	return done, nil
}

func (d *FileDisk) Flush() error {
	if d.readOnly {
		return nil
	}
	if err := d.file.Sync(); err != nil {
		return err
	}
	d.flushSeq.Add(1)
	return nil
}

func (d *FileDisk) Close() error {
	var err error
	d.closeMu.Do(func() {
		err = d.file.Close()
	})
	return err
}

// EnsureDataDisk creates dstPath from a gzipped kwsparse template (KWSPARS1) if dstPath
// does not already exist.
func EnsureDataDisk(dstPath, templatePath string) error {
	if _, err := os.Stat(dstPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if templatePath == "" {
		return fmt.Errorf("data disk %s does not exist and no template path provided", dstPath)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	return unpackKwsparseGzip(templatePath, dstPath)
}

func unpackKwsparseGzip(srcPath, dstPath string) error {
	sf, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open kwsparse template %s: %w", srcPath, err)
	}
	defer sf.Close()

	gz, err := gzip.NewReader(sf)
	if err != nil {
		return fmt.Errorf("gzip reader %s: %w", srcPath, err)
	}
	defer gz.Close()

	var hdr [24]byte
	if _, err := io.ReadFull(gz, hdr[:]); err != nil {
		return fmt.Errorf("read kwsparse header: %w", err)
	}
	if string(hdr[0:8]) != "KWSPARS1" {
		return fmt.Errorf("invalid kwsparse magic %q", string(hdr[0:8]))
	}
	imgSize := binary.LittleEndian.Uint64(hdr[8:16])
	blockSize := binary.LittleEndian.Uint32(hdr[16:20])
	count := binary.LittleEndian.Uint32(hdr[20:24])
	if blockSize < 512 || (blockSize&(blockSize-1)) != 0 {
		return fmt.Errorf("invalid kwsparse block size %d", blockSize)
	}

	idxBytes := make([]byte, uint64(count)*8)
	if _, err := io.ReadFull(gz, idxBytes); err != nil {
		return fmt.Errorf("read kwsparse indices: %w", err)
	}
	indices := make([]uint64, count)
	for i := uint32(0); i < count; i++ {
		indices[i] = binary.LittleEndian.Uint64(idxBytes[i*8 : i*8+8])
	}

	tmpPath := dstPath + ".tmp"
	df, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o644)
	if err != nil {
		return fmt.Errorf("create temp data disk %s: %w", tmpPath, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = df.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := df.Truncate(int64(imgSize)); err != nil {
		return fmt.Errorf("truncate data disk to %d bytes: %w", imgSize, err)
	}

	blockBuf := make([]byte, blockSize)
	for _, blkIdx := range indices {
		if _, err := io.ReadFull(gz, blockBuf); err != nil {
			return fmt.Errorf("read kwsparse block %d: %w", blkIdx, err)
		}
		off := int64(blkIdx) * int64(blockSize)
		if off+int64(blockSize) > int64(imgSize) {
			return fmt.Errorf("kwsparse block %d out of range", blkIdx)
		}
		if _, err := df.WriteAt(blockBuf, off); err != nil {
			return fmt.Errorf("write kwsparse block %d: %w", blkIdx, err)
		}
	}
	if err := df.Sync(); err != nil {
		return fmt.Errorf("sync data disk: %w", err)
	}
	if err := df.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	ok = true
	return nil
}

// --- Host controller for kwblk ---

// Optional instrumentation runs on the worker while kwblk still owns the
// request, immediately before publishing completion to Linux.
var BeforeCompletion atomic.Pointer[func(*runtime.VM, uint64, uint64)]

type segDesc struct {
	gpa uint64
	len uint64
}

type blkJob struct {
	reqGPA uint64
	devIdx uint32
	op     uint32
	off    uint64
	bytes  uint64
	segs   []segDesc
	views  []uintptr
}

type diskWorker struct {
	dev BlockDevice
	ch  chan blkJob
}

// Stats exposes block I/O counters for testing and diagnostics.
type Stats struct {
	Reads        uint64
	Writes       uint64
	Flushes      uint64
	BytesRead    uint64
	BytesWritten uint64
	AsyncCount   uint64
	InFlight     uint64
	Views        uint64
}

// Host bridges kwblk device calls to one or more BlockDevice backends with
// per-disk FIFO async workers (preserving strict write->flush ordering).
type Host struct {
	vm      *runtime.VM
	workers []*diskWorker
	wg      sync.WaitGroup

	doneMu sync.Mutex
	done   []uint64

	closed atomic.Bool

	reads        atomic.Uint64
	writes       atomic.Uint64
	flushes      atomic.Uint64
	bytesRead    atomic.Uint64
	bytesWritten atomic.Uint64
	asyncCount   atomic.Uint64
	inFlight     atomic.Uint64
	views        atomic.Uint64
}

// NewHost attaches disks (index i -> /dev/wd('a'+i)) to vm and starts one FIFO worker per disk.
func NewHost(vm *runtime.VM, disks []BlockDevice) *Host {
	if len(disks) > MaxDevices {
		disks = disks[:MaxDevices]
	}
	h := &Host{
		vm:      vm,
		workers: make([]*diskWorker, len(disks)),
	}
	for i, d := range disks {
		w := &diskWorker{
			dev: d,
			ch:  make(chan blkJob, 256),
		}
		h.workers[i] = w
		h.wg.Add(1)
		go h.runWorker(w)
	}
	vm.SetDeviceHandler(abi.DevBlk, h.handleDeviceCall)
	vm.RegisterStopHook(h.Stop)
	return h
}

// Stats returns a snapshot of block I/O counters.
func (h *Host) Stats() Stats {
	return Stats{
		Reads:        h.reads.Load(),
		Writes:       h.writes.Load(),
		Flushes:      h.flushes.Load(),
		BytesRead:    h.bytesRead.Load(),
		BytesWritten: h.bytesWritten.Load(),
		AsyncCount:   h.asyncCount.Load(),
		InFlight:     h.inFlight.Load(), Views: h.views.Load(),
	}
}

// Disks returns the attached BlockDevice slice.
func (h *Host) Disks() []BlockDevice {
	out := make([]BlockDevice, len(h.workers))
	for i, w := range h.workers {
		out[i] = w.dev
	}
	return out
}

// Stop shuts down all per-disk workers, waits for in-flight I/O to complete,
// and closes every attached BlockDevice. Idempotent.
func (h *Host) Stop() {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	for _, w := range h.workers {
		close(w.ch)
	}
	h.wg.Wait()
	for _, w := range h.workers {
		_ = w.dev.Close()
	}
}

func (h *Host) handleDeviceCall(vm *runtime.VM, req *abi.DeviceReq) int32 {
	switch req.OpID {
	case abi.OpBlockInfo:
		devIdx := uint32(req.Args[0])
		infoGPA := req.Args[1]
		if int(devIdx) >= len(h.workers) {
			req.Result = abi.ErrnoENODEV
			return 0
		}
		dst, ok := vm.SliceRW(infoGPA, 16)
		if !ok {
			req.Result = abi.ErrnoEFAULT
			return 0
		}
		d := h.workers[devIdx].dev
		flags := d.Flags()
		if d.ReadOnly() {
			flags |= FlagReadOnly
		}
		bs := d.BlockSize()
		if bs == 0 {
			bs = 512
		}
		binary.LittleEndian.PutUint64(dst[0:8], d.Size())
		binary.LittleEndian.PutUint32(dst[8:12], flags)
		binary.LittleEndian.PutUint32(dst[12:16], bs)
		req.Result = 0
		return 0

	case abi.OpBlockSubmit:
		req.Result = int64(h.submit(req.Args[0]))
		return 0

	case abi.OpBlockReap:
		h.doneMu.Lock()
		var gpa uint64
		if len(h.done) > 0 {
			gpa = h.done[0]
			h.done = h.done[1:]
		}
		h.doneMu.Unlock()
		req.Result = int64(gpa)
		return 0

	default:
		req.Result = abi.ErrnoENODEV
		return int32(abi.ErrnoENODEV)
	}
}

func (h *Host) submit(reqGPA uint64) int32 {
	if h.closed.Load() {
		return int32(abi.ErrnoEIO)
	}
	hdr, ok := h.vm.SliceRW(reqGPA, reqSegs)
	if !ok {
		return int32(abi.ErrnoEFAULT)
	}
	devIdx := binary.LittleEndian.Uint32(hdr[0:4])
	op := binary.LittleEndian.Uint32(hdr[4:8])
	sector := binary.LittleEndian.Uint64(hdr[8:16])
	numBytes := binary.LittleEndian.Uint64(hdr[16:24])
	nrSegs := binary.LittleEndian.Uint32(hdr[24:28])

	if int(devIdx) >= len(h.workers) {
		return int32(abi.ErrnoENODEV)
	}
	w := h.workers[devIdx]
	d := w.dev
	off := sector * 512

	if op != opFlush {
		if off > d.Size() || numBytes > d.Size()-off {
			return int32(abi.ErrnoEIO)
		}
	}

	var segs []segDesc
	switch op {
	case opRead:
		h.reads.Add(1)
		h.bytesRead.Add(numBytes)
	case opWrite:
		if d.ReadOnly() {
			return int32(abi.ErrnoEROFS)
		}
		h.writes.Add(1)
		h.bytesWritten.Add(numBytes)
	case opFlush:
		h.flushes.Add(1)
	case opDiscard, opWriteZeroes:
		return int32(abi.ErrnoEOPNOTSUPP)
	default:
		return int32(abi.ErrnoEOPNOTSUPP)
	}

	if op == opRead || op == opWrite {
		if nrSegs > 4096 {
			return int32(abi.ErrnoEINVAL)
		}
		segBytes, ok := h.vm.SliceRO(reqGPA+reqSegs, uint64(nrSegs)*16)
		if !ok {
			return int32(abi.ErrnoEFAULT)
		}
		segs = make([]segDesc, nrSegs)
		for i := uint32(0); i < nrSegs; i++ {
			addr := binary.LittleEndian.Uint64(segBytes[i*16 : i*16+8])
			ln := binary.LittleEndian.Uint64(segBytes[i*16+8 : i*16+16])
			if op == opRead {
				if _, ok := h.vm.SliceRW(addr, ln); !ok {
					return int32(abi.ErrnoEFAULT)
				}
			} else {
				if _, ok := h.vm.SliceRO(addr, ln); !ok {
					return int32(abi.ErrnoEFAULT)
				}
			}
			segs[i] = segDesc{gpa: addr, len: ln}
		}
	}

	job := blkJob{
		reqGPA: reqGPA,
		devIdx: devIdx,
		op:     op,
		off:    off,
		bytes:  numBytes,
		segs:   segs,
	}

	// Keep both the header and data live from enqueue until before publishing
	// the completion. Segments already have their bounds checked above.
	pin := func(addr, n uint64) bool {
		view, err := h.vm.RetainBlock(addr, n)
		if view != 0 {
			job.views = append(job.views, view)
			h.views.Add(1)
		}
		return err == nil
	}
	h.inFlight.Add(1)
	if !pin(reqGPA, reqSegs) {
		h.release(job)
		return int32(abi.ErrnoEFAULT)
	}
	for _, seg := range segs {
		if !pin(seg.gpa, seg.len) {
			h.release(job)
			return int32(abi.ErrnoEFAULT)
		}
	}
	select {
	case w.ch <- job:
		h.asyncCount.Add(1)
		return 1 // async completion via reap + IRQBlock
	default:
		// Fallback to synchronous completion if queue is saturated.
		defer h.release(job)
		return h.executeJob(w.dev, job)
	}
}

func (h *Host) executeJob(d BlockDevice, job blkJob) int32 {
	switch job.op {
	case opRead:
		off := int64(job.off)
		for _, s := range job.segs {
			dst, ok := h.vm.SliceRW(s.gpa, s.len)
			if !ok {
				return int32(abi.ErrnoEFAULT)
			}
			if _, err := d.ReadAt(dst, off); err != nil {
				return int32(abi.ErrnoEIO)
			}
			off += int64(s.len)
		}
		return 0

	case opWrite:
		off := int64(job.off)
		for _, s := range job.segs {
			src, ok := h.vm.SliceRO(s.gpa, s.len)
			if !ok {
				return int32(abi.ErrnoEFAULT)
			}
			if _, err := d.WriteAt(src, off); err != nil {
				return int32(abi.ErrnoEIO)
			}
			off += int64(s.len)
		}
		return 0

	case opFlush:
		if err := d.Flush(); err != nil {
			return int32(abi.ErrnoEIO)
		}
		return 0

	default:
		return int32(abi.ErrnoEOPNOTSUPP)
	}
}

func (h *Host) release(job blkJob) {
	for _, handle := range job.views {
		h.vm.ReleaseBlock(handle)
		h.views.Add(^uint64(0))
	}
	h.inFlight.Add(^uint64(0))
}

func (h *Host) runWorker(w *diskWorker) {
	defer h.wg.Done()
	for job := range w.ch {
		status := h.executeJob(w.dev, job)
		if hook := BeforeCompletion.Load(); hook != nil && len(job.segs) > 0 {
			(*hook)(h.vm, job.segs[0].gpa, job.segs[0].len)
		}
		if h.closed.Load() {
			h.release(job)
			continue
		}
		if stSlice, ok := h.vm.SliceRW(job.reqGPA+reqStatus, 4); ok {
			binary.LittleEndian.PutUint32(stSlice, uint32(status))
		}
		h.release(job)
		h.doneMu.Lock()
		h.done = append(h.done, job.reqGPA)
		h.doneMu.Unlock()
		h.vm.RaiseIRQ(abi.IRQBlock)
	}
}
