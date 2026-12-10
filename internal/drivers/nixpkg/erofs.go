package nixpkg

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

const (
	erofsSuperOffset           = 1024
	erofsSuperMagic            = 0xE0F5E1E2
	erofsBlkSize               = 4096
	erofsBlkBits               = 12
	erofsISlotSize             = 32
	erofsNullAddr              = 0xFFFFFFFF
	erofsFeatureCompatSBChksum = 0x01
	erofsInodeExtSize          = 64
	erofsDirentSize            = 12
	erofsSuperblockSize        = 128

	erofsLayoutFlatPlain  = 0
	erofsLayoutFlatInline = 2

	erofsFTRegFile = 1
	erofsFTDir     = 2
	erofsFTSymlink = 7

	erofsSIFReg = 0o100000
	erofsSIFDir = 0o040000
	erofsSIFLnk = 0o120000
)

type erofsNodeKind uint8

const (
	erofsNodeDir erofsNodeKind = iota + 1
	erofsNodeFile
	erofsNodeSymlink
)

type erofsNode struct {
	kind       erofsNodeKind
	mode       uint16 // permission bits (e.g. 0o755, 0o644)
	children   map[string]*erofsNode
	data       []byte // inline regular-file or symlink target bytes
	srcPath    string // optional backing file path for zero-copy streaming
	srcOffset  int64
	size       int64
	sortedKeys []string
}

func newEROFSRoot() *erofsNode {
	return &erofsNode{
		kind:     erofsNodeDir,
		mode:     0o755,
		children: make(map[string]*erofsNode),
	}
}

func (r *erofsNode) ensureDir(slashPath string) *erofsNode {
	cur := r
	trimmed := strings.Trim(slashPath, "/")
	if trimmed == "" {
		return cur
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur.children == nil {
			cur.children = make(map[string]*erofsNode)
		}
		next := cur.children[seg]
		if next == nil {
			next = &erofsNode{
				kind:     erofsNodeDir,
				mode:     0o755,
				children: make(map[string]*erofsNode),
			}
			cur.children[seg] = next
		}
		cur = next
	}
	return cur
}

func (r *erofsNode) addFileBytes(slashPath string, mode uint16, data []byte) {
	trimmed := strings.Trim(slashPath, "/")
	if trimmed == "" {
		return
	}
	dirPath, name := path.Split(trimmed)
	parent := r.ensureDir(dirPath)
	parent.children[name] = &erofsNode{
		kind: erofsNodeFile,
		mode: mode & 0o777,
		data: data,
		size: int64(len(data)),
	}
}

func (r *erofsNode) addFileSlice(slashPath string, mode uint16, srcPath string, offset, size int64) {
	trimmed := strings.Trim(slashPath, "/")
	if trimmed == "" {
		return
	}
	dirPath, name := path.Split(trimmed)
	parent := r.ensureDir(dirPath)
	parent.children[name] = &erofsNode{
		kind:      erofsNodeFile,
		mode:      mode & 0o777,
		srcPath:   srcPath,
		srcOffset: offset,
		size:      size,
	}
}

func (r *erofsNode) addSymlink(slashPath, target string) {
	trimmed := strings.Trim(slashPath, "/")
	if trimmed == "" {
		return
	}
	dirPath, name := path.Split(trimmed)
	parent := r.ensureDir(dirPath)
	parent.children[name] = &erofsNode{
		kind: erofsNodeSymlink,
		mode: 0o777,
		data: []byte(target),
		size: int64(len(target)),
	}
}

func (r *erofsNode) lookup(slashPath string) *erofsNode {
	cur := r
	trimmed := strings.Trim(slashPath, "/")
	if trimmed == "" {
		return cur
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if cur == nil || cur.kind != erofsNodeDir {
			return nil
		}
		cur = cur.children[seg]
	}
	return cur
}

type erofsInodePlan struct {
	node           *erofsNode
	nid            uint32
	parentNID      uint32
	dataLayout     uint8
	dataBlockStart uint32
	dataBlockCount uint32
	inlineTailSize uint32
	dirData        []byte
}

type erofsLayoutState struct {
	plans            []*erofsInodePlan
	currentMetaOff   uint64
	currentDataBlock uint32
	metaBlkAddr      uint32
	rootNID          uint32
	inodeCount       uint64
}

func decideEROFSLayout(dataSize uint64, metaOff uint64, curDataBlk *uint32) (layout uint8, inlineTail, blkCount, blkStart uint32) {
	tail := dataSize % erofsBlkSize
	fullBlocks := dataSize / erofsBlkSize

	if dataSize == 0 {
		return erofsLayoutFlatPlain, 0, 0, erofsNullAddr
	}
	if tail == 0 {
		start := *curDataBlk
		*curDataBlk += uint32(fullBlocks)
		return erofsLayoutFlatPlain, 0, uint32(fullBlocks), start
	}
	posInBlk := metaOff % erofsBlkSize
	remInBlk := erofsBlkSize - posInBlk
	if erofsInodeExtSize+tail <= remInBlk {
		start := uint32(erofsNullAddr)
		if fullBlocks > 0 {
			start = *curDataBlk
			*curDataBlk += uint32(fullBlocks)
		}
		return erofsLayoutFlatInline, uint32(tail), uint32(fullBlocks), start
	}
	start := *curDataBlk
	*curDataBlk += uint32(fullBlocks + 1)
	return erofsLayoutFlatPlain, 0, uint32(fullBlocks + 1), start
}

func (s *erofsLayoutState) allocNID() uint32 {
	metaBase := uint64(s.metaBlkAddr) * erofsBlkSize
	nidOff := s.currentMetaOff - metaBase
	if rem := nidOff % erofsISlotSize; rem != 0 {
		s.currentMetaOff += erofsISlotSize - rem
		nidOff = s.currentMetaOff - metaBase
	}
	return uint32(nidOff / erofsISlotSize)
}

func (n *erofsNode) childNamesSorted() []string {
	if n.sortedKeys != nil {
		return n.sortedKeys
	}
	names := make([]string, 0, len(n.children))
	for k := range n.children {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		return bytes.Compare([]byte(names[i]), []byte(names[j])) < 0
	})
	n.sortedKeys = names
	return names
}

func computeEROFSDirDataSize(dir *erofsNode) uint32 {
	names := make([][]byte, 0, 2+len(dir.children))
	names = append(names, []byte("."), []byte(".."))
	for _, name := range dir.childNamesSorted() {
		names = append(names, []byte(name))
	}
	sort.Slice(names, func(i, j int) bool {
		return bytes.Compare(names[i], names[j]) < 0
	})

	var total uint32
	idx := 0
	for idx < len(names) {
		entries := 0
		nameArea := 0
		for _, nm := range names[idx:] {
			newDir := (entries + 1) * erofsDirentSize
			newName := nameArea + len(nm)
			if newDir+newName > erofsBlkSize {
				break
			}
			nameArea = newName
			entries++
		}
		if entries == 0 {
			entries = 1
			nameArea = len(names[idx])
		}
		if idx+entries < len(names) {
			total += erofsBlkSize
		} else {
			total += uint32(entries*erofsDirentSize + nameArea)
		}
		idx += entries
	}
	return total
}

type erofsDirent struct {
	name     []byte
	nid      uint64
	fileType uint8
}

func serializeEROFSDir(dir *erofsNode, ownNID, parentNID uint32, childNIDs map[string]uint32) []byte {
	entries := make([]erofsDirent, 0, 2+len(dir.children))
	entries = append(entries,
		erofsDirent{name: []byte("."), nid: uint64(ownNID), fileType: erofsFTDir},
		erofsDirent{name: []byte(".."), nid: uint64(parentNID), fileType: erofsFTDir},
	)
	for _, name := range dir.childNamesSorted() {
		child := dir.children[name]
		ft := uint8(erofsFTRegFile)
		switch child.kind {
		case erofsNodeDir:
			ft = erofsFTDir
		case erofsNodeSymlink:
			ft = erofsFTSymlink
		}
		entries = append(entries, erofsDirent{
			name:     []byte(name),
			nid:      uint64(childNIDs[name]),
			fileType: ft,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return bytes.Compare(entries[i].name, entries[j].name) < 0
	})

	var out bytes.Buffer
	idx := 0
	for idx < len(entries) {
		blockEntries := 0
		nameTotal := 0
		for _, e := range entries[idx:] {
			newDir := (blockEntries + 1) * erofsDirentSize
			newName := nameTotal + len(e.name)
			if newDir+newName > erofsBlkSize {
				break
			}
			nameTotal = newName
			blockEntries++
		}
		if blockEntries == 0 {
			blockEntries = 1
			nameTotal = len(entries[idx].name)
		}

		direntArea := blockEntries * erofsDirentSize
		isLast := idx+blockEntries >= len(entries)
		blkLen := erofsBlkSize
		if isLast {
			blkLen = direntArea + nameTotal
		}
		blk := make([]byte, blkLen)
		nameOff := direntArea
		for i := 0; i < blockEntries; i++ {
			e := entries[idx+i]
			off := i * erofsDirentSize
			binary.LittleEndian.PutUint64(blk[off:off+8], e.nid)
			binary.LittleEndian.PutUint16(blk[off+8:off+10], uint16(nameOff))
			blk[off+10] = e.fileType
			blk[off+11] = 0
			copy(blk[nameOff:nameOff+len(e.name)], e.name)
			nameOff += len(e.name)
		}
		out.Write(blk)
		idx += blockEntries
	}
	return out.Bytes()
}

func planEROFSDir(dir *erofsNode, parentNID uint32, state *erofsLayoutState, isRoot bool) uint32 {
	plan := &erofsInodePlan{node: dir}
	state.plans = append(state.plans, plan)
	state.inodeCount++

	nid := state.allocNID()
	dirSize := uint64(computeEROFSDirDataSize(dir))
	layout, inlineTail, blkCount, blkStart := decideEROFSLayout(dirSize, state.currentMetaOff, &state.currentDataBlock)
	totalSize := uint64(erofsInodeExtSize) + uint64(inlineTail)
	slots := (totalSize + erofsISlotSize - 1) / erofsISlotSize
	state.currentMetaOff += slots * erofsISlotSize

	plan.nid = nid
	if isRoot {
		plan.parentNID = nid
		state.rootNID = nid
	} else {
		plan.parentNID = parentNID
	}
	plan.dataLayout = layout
	plan.inlineTailSize = inlineTail
	plan.dataBlockCount = blkCount
	plan.dataBlockStart = blkStart

	childNIDs := make(map[string]uint32, len(dir.children))
	for _, name := range dir.childNamesSorted() {
		child := dir.children[name]
		if child.kind == erofsNodeDir {
			childNIDs[name] = planEROFSDir(child, nid, state, false)
		} else {
			childNIDs[name] = planEROFSLeaf(child, state)
		}
	}
	plan.dirData = serializeEROFSDir(dir, nid, plan.parentNID, childNIDs)
	return nid
}

func planEROFSLeaf(node *erofsNode, state *erofsLayoutState) uint32 {
	plan := &erofsInodePlan{node: node}
	state.plans = append(state.plans, plan)
	state.inodeCount++

	nid := state.allocNID()
	layout, inlineTail, blkCount, blkStart := decideEROFSLayout(uint64(node.size), state.currentMetaOff, &state.currentDataBlock)
	totalSize := uint64(erofsInodeExtSize) + uint64(inlineTail)
	slots := (totalSize + erofsISlotSize - 1) / erofsISlotSize
	state.currentMetaOff += slots * erofsISlotSize

	plan.nid = nid
	plan.dataLayout = layout
	plan.inlineTailSize = inlineTail
	plan.dataBlockCount = blkCount
	plan.dataBlockStart = blkStart
	return nid
}

// WriteEROFS writes root as an uncompressed EROFS v1 image at outPath.
func WriteEROFS(root *erofsNode, outPath string) error {
	if root == nil || root.kind != erofsNodeDir {
		return fmt.Errorf("erofs: root must be a directory")
	}
	state := &erofsLayoutState{
		metaBlkAddr:    1,
		currentMetaOff: erofsBlkSize,
	}
	planEROFSDir(root, 0, state, true)
	if state.rootNID > 0xFFFF {
		return fmt.Errorf("erofs: root NID %d overflows uint16", state.rootNID)
	}

	metaEnd := ((state.currentMetaOff + erofsBlkSize - 1) / erofsBlkSize) * erofsBlkSize
	dataStartBlock := uint32(metaEnd / erofsBlkSize)
	totalBlocks := dataStartBlock + state.currentDataBlock

	tmpPath := outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("erofs: create %s: %w", tmpPath, err)
	}
	defer func() {
		if f != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	srcFiles := make(map[string]*os.File)
	defer func() {
		for _, sf := range srcFiles {
			_ = sf.Close()
		}
	}()
	openSrc := func(p string) (*os.File, error) {
		if sf := srcFiles[p]; sf != nil {
			return sf, nil
		}
		sf, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		srcFiles[p] = sf
		return sf, nil
	}

	bw := bufio.NewWriterSize(f, 256<<10)
	var zeros [erofsBlkSize]byte

	// 1. Write block 0 (superblock) and metadata area up to metaEnd.
	var sb [erofsSuperblockSize]byte
	binary.LittleEndian.PutUint32(sb[0x00:0x04], erofsSuperMagic)
	binary.LittleEndian.PutUint32(sb[0x08:0x0C], erofsFeatureCompatSBChksum)
	sb[0x0C] = erofsBlkBits
	sb[0x0D] = 0
	binary.LittleEndian.PutUint16(sb[0x0E:0x10], uint16(state.rootNID))
	binary.LittleEndian.PutUint64(sb[0x10:0x18], state.inodeCount)
	binary.LittleEndian.PutUint32(sb[0x24:0x28], totalBlocks)
	binary.LittleEndian.PutUint32(sb[0x28:0x2C], state.metaBlkAddr)

	var blk0 [erofsBlkSize]byte
	copy(blk0[erofsSuperOffset:erofsSuperOffset+erofsSuperblockSize], sb[:])
	castagnoli := crc32.MakeTable(crc32.Castagnoli)
	checksum := ^crc32.Checksum(blk0[erofsSuperOffset:], castagnoli)
	binary.LittleEndian.PutUint32(blk0[erofsSuperOffset+0x04:erofsSuperOffset+0x08], checksum)
	if _, err := bw.Write(blk0[:]); err != nil {
		return err
	}

	// Write metadata slots sequentially from offset 4096.
	cursor := uint64(erofsBlkSize)
	for _, p := range state.plans {
		inodeOff := uint64(state.metaBlkAddr)*erofsBlkSize + uint64(p.nid)*erofsISlotSize
		for cursor < inodeOff {
			step := inodeOff - cursor
			if step > erofsBlkSize {
				step = erofsBlkSize
			}
			if _, err := bw.Write(zeros[:step]); err != nil {
				return err
			}
			cursor += step
		}

		var inode [erofsInodeExtSize]byte
		iFormat := uint16(1) | (uint16(p.dataLayout) << 1)
		binary.LittleEndian.PutUint16(inode[0:2], iFormat)
		binary.LittleEndian.PutUint16(inode[2:4], 0)

		var typeBits uint16
		var iSize uint64
		var nlink uint32 = 1
		switch p.node.kind {
		case erofsNodeDir:
			typeBits = erofsSIFDir
			iSize = uint64(len(p.dirData))
			nlink = 2
			for _, child := range p.node.children {
				if child.kind == erofsNodeDir {
					nlink++
				}
			}
		case erofsNodeFile:
			typeBits = erofsSIFReg
			iSize = uint64(p.node.size)
		case erofsNodeSymlink:
			typeBits = erofsSIFLnk
			iSize = uint64(p.node.size)
		}
		binary.LittleEndian.PutUint16(inode[4:6], typeBits|(p.node.mode&0o777))
		binary.LittleEndian.PutUint64(inode[8:16], iSize)
		iU := uint32(erofsNullAddr)
		if p.dataBlockStart != erofsNullAddr {
			iU = dataStartBlock + p.dataBlockStart
		}
		binary.LittleEndian.PutUint32(inode[16:20], iU)
		binary.LittleEndian.PutUint32(inode[20:24], p.nid)
		binary.LittleEndian.PutUint32(inode[44:48], nlink)

		if _, err := bw.Write(inode[:]); err != nil {
			return err
		}
		cursor += erofsInodeExtSize

		if p.inlineTailSize > 0 {
			fullBytes := int64(p.dataBlockCount) * erofsBlkSize
			switch p.node.kind {
			case erofsNodeDir:
				if _, err := bw.Write(p.dirData[fullBytes:]); err != nil {
					return err
				}
			case erofsNodeSymlink:
				if _, err := bw.Write(p.node.data[fullBytes:]); err != nil {
					return err
				}
			case erofsNodeFile:
				if p.node.srcPath != "" {
					sf, oerr := openSrc(p.node.srcPath)
					if oerr != nil {
						return oerr
					}
					if _, serr := sf.Seek(p.node.srcOffset+fullBytes, io.SeekStart); serr != nil {
						return serr
					}
					if _, cerr := io.CopyN(bw, sf, int64(p.inlineTailSize)); cerr != nil {
						return cerr
					}
				} else {
					if _, err := bw.Write(p.node.data[fullBytes:]); err != nil {
						return err
					}
				}
			}
			cursor += uint64(p.inlineTailSize)
		}
	}

	for cursor < metaEnd {
		step := metaEnd - cursor
		if step > erofsBlkSize {
			step = erofsBlkSize
		}
		if _, err := bw.Write(zeros[:step]); err != nil {
			return err
		}
		cursor += step
	}

	// 2. Write data blocks sequentially in allocation order.
	for _, p := range state.plans {
		if p.dataBlockCount == 0 || p.dataBlockStart == erofsNullAddr {
			continue
		}
		targetOff := uint64(dataStartBlock+p.dataBlockStart) * erofsBlkSize
		for cursor < targetOff {
			step := targetOff - cursor
			if step > erofsBlkSize {
				step = erofsBlkSize
			}
			if _, err := bw.Write(zeros[:step]); err != nil {
				return err
			}
			cursor += step
		}

		fullBlockBytes := int64(p.dataBlockCount) * erofsBlkSize
		var written int64
		switch p.node.kind {
		case erofsNodeDir:
			n := int64(len(p.dirData))
			if n > fullBlockBytes {
				n = fullBlockBytes
			}
			if _, err := bw.Write(p.dirData[:n]); err != nil {
				return err
			}
			written = n
		case erofsNodeSymlink:
			n := int64(len(p.node.data))
			if n > fullBlockBytes {
				n = fullBlockBytes
			}
			if _, err := bw.Write(p.node.data[:n]); err != nil {
				return err
			}
			written = n
		case erofsNodeFile:
			n := p.node.size
			if n > fullBlockBytes {
				n = fullBlockBytes
			}
			if p.node.srcPath != "" {
				sf, oerr := openSrc(p.node.srcPath)
				if oerr != nil {
					return oerr
				}
				if _, serr := sf.Seek(p.node.srcOffset, io.SeekStart); serr != nil {
					return serr
				}
				if _, cerr := io.CopyN(bw, sf, n); cerr != nil {
					return cerr
				}
			} else {
				if _, err := bw.Write(p.node.data[:n]); err != nil {
					return err
				}
			}
			written = n
		}
		if pad := fullBlockBytes - written; pad > 0 {
			for pad > 0 {
				step := pad
				if step > erofsBlkSize {
					step = erofsBlkSize
				}
				if _, err := bw.Write(zeros[:step]); err != nil {
					return err
				}
				pad -= step
			}
		}
		cursor += uint64(fullBlockBytes)
	}

	if err := bw.Flush(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	f = nil
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
