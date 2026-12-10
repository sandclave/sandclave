package nixpkg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// NAREntryKind identifies the filesystem object type encoded in a Nix Archive (NAR).
type NAREntryKind uint8

const (
	NARRegular NAREntryKind = iota + 1
	NARDirectory
	NARSymlink
)

const (
	maxNARDepth   = 128
	maxNAREntries = 200_000
	maxNARNameLen = 4096
	maxNARAtomLen = 64 * 1024
)

// NAREntry describes one parsed entry from a NAR v1 stream.
type NAREntry struct {
	Path       string
	Kind       NAREntryKind
	Executable bool
	Target     string
	Size       int64
	DataOffset int64
	Reader     io.Reader
}

// NARNode represents an in-memory NAR tree node used by WriteNAR (primarily for tests).
type NARNode struct {
	Kind       NAREntryKind
	Executable bool
	Target     string
	Data       []byte
	Entries    map[string]*NARNode
}

type narCountingReader struct {
	r io.Reader
	n int64
}

func (c *narCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type narCountingWriter struct {
	w io.Writer
}

// ParseNAR streams a NAR v1 archive from r and invokes visit for each entry in
// pre-order traversal. Callers may read from entry.Reader (for NARRegular) or
// skip it to record (entry.DataOffset, entry.Size) for zero-copy slicing.
func ParseNAR(r io.Reader, visit func(NAREntry) error) error {
	cr := &narCountingReader{r: r}
	magic, err := readNARString(cr, 64)
	if err != nil {
		return fmt.Errorf("nar: read magic: %w", err)
	}
	if magic != "nix-archive-1" {
		return fmt.Errorf("nar: invalid magic %q", magic)
	}
	var count int
	if err := parseNARNode(cr, "", 0, &count, visit); err != nil {
		return err
	}
	// Ensure no trailing garbage remains beyond EOF.
	var extra [1]byte
	if n, err := cr.Read(extra[:]); n > 0 {
		return fmt.Errorf("nar: unexpected trailing bytes after root node")
	} else if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("nar: trailing read: %w", err)
	}
	return nil
}

func parseNARNode(cr *narCountingReader, relPath string, depth int, count *int, visit func(NAREntry) error) error {
	if depth > maxNARDepth {
		return fmt.Errorf("nar: directory depth exceeds %d", maxNARDepth)
	}
	*count++
	if *count > maxNAREntries {
		return fmt.Errorf("nar: entry count exceeds %d", maxNAREntries)
	}

	if err := expectNARString(cr, "("); err != nil {
		return err
	}
	if err := expectNARString(cr, "type"); err != nil {
		return err
	}
	kindStr, err := readNARString(cr, 64)
	if err != nil {
		return fmt.Errorf("nar: read type at %q: %w", relPath, err)
	}

	switch kindStr {
	case "regular":
		tok, err := readNARString(cr, 64)
		if err != nil {
			return err
		}
		exec := false
		if tok == "executable" {
			if err := expectNARString(cr, ""); err != nil {
				return err
			}
			exec = true
			tok, err = readNARString(cr, 64)
			if err != nil {
				return err
			}
		}
		if tok != "contents" {
			return fmt.Errorf("nar: expected \"contents\" at %q, got %q", relPath, tok)
		}
		sizeU, err := readNARUint64(cr)
		if err != nil {
			return fmt.Errorf("nar: read size at %q: %w", relPath, err)
		}
		if sizeU > 1<<62 {
			return fmt.Errorf("nar: file %q too large (%d)", relPath, sizeU)
		}
		size := int64(sizeU)
		dataOffset := cr.n
		lr := &io.LimitedReader{R: cr, N: size}
		if visit != nil {
			if err := visit(NAREntry{
				Path:       relPath,
				Kind:       NARRegular,
				Executable: exec,
				Size:       size,
				DataOffset: dataOffset,
				Reader:     lr,
			}); err != nil {
				return err
			}
		}
		if lr.N > 0 {
			if _, err := io.CopyN(io.Discard, lr, lr.N); err != nil {
				return fmt.Errorf("nar: skip contents at %q: %w", relPath, err)
			}
		}
		if err := skipNARPadding(cr, sizeU); err != nil {
			return fmt.Errorf("nar: padding at %q: %w", relPath, err)
		}
		return expectNARString(cr, ")")

	case "symlink":
		if err := expectNARString(cr, "target"); err != nil {
			return err
		}
		target, err := readNARString(cr, maxNARAtomLen)
		if err != nil {
			return fmt.Errorf("nar: read symlink target at %q: %w", relPath, err)
		}
		if visit != nil {
			if err := visit(NAREntry{
				Path:   relPath,
				Kind:   NARSymlink,
				Target: target,
			}); err != nil {
				return err
			}
		}
		return expectNARString(cr, ")")

	case "directory":
		if visit != nil {
			if err := visit(NAREntry{
				Path: relPath,
				Kind: NARDirectory,
			}); err != nil {
				return err
			}
		}
		for {
			tok, err := readNARString(cr, 64)
			if err != nil {
				return err
			}
			if tok == ")" {
				return nil
			}
			if tok != "entry" {
				return fmt.Errorf("nar: expected \"entry\" or \")\" at %q, got %q", relPath, tok)
			}
			if err := expectNARString(cr, "("); err != nil {
				return err
			}
			if err := expectNARString(cr, "name"); err != nil {
				return err
			}
			name, err := readNARString(cr, maxNARNameLen)
			if err != nil {
				return fmt.Errorf("nar: read entry name under %q: %w", relPath, err)
			}
			if err := validateNARName(name); err != nil {
				return err
			}
			if err := expectNARString(cr, "node"); err != nil {
				return err
			}
			childPath := name
			if relPath != "" {
				childPath = relPath + "/" + name
			}
			if err := parseNARNode(cr, childPath, depth+1, count, visit); err != nil {
				return err
			}
			if err := expectNARString(cr, ")"); err != nil {
				return err
			}
		}

	default:
		return fmt.Errorf("nar: unknown node type %q at %q", kindStr, relPath)
	}
}

func validateNARName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("nar: invalid entry name %q", name)
	}
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("nar: invalid characters in entry name %q", name)
	}
	return nil
}

func readNARUint64(r io.Reader) (uint64, error) {
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(buf[:]), nil
}

func readNARString(r io.Reader, maxLen uint64) (string, error) {
	n, err := readNARUint64(r)
	if err != nil {
		return "", err
	}
	if n > maxLen {
		return "", fmt.Errorf("string length %d exceeds max %d", n, maxLen)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	if err := skipNARPadding(r, n); err != nil {
		return "", err
	}
	return string(buf), nil
}

func expectNARString(r io.Reader, want string) error {
	got, err := readNARString(r, uint64(len(want)+64))
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("nar: expected %q, got %q", want, got)
	}
	return nil
}

func skipNARPadding(r io.Reader, n uint64) error {
	rem := n % 8
	if rem == 0 {
		return nil
	}
	var pad [8]byte
	_, err := io.ReadFull(r, pad[:8-rem])
	return err
}

// WriteNAR serializes root as a canonical Nix Archive (NAR v1) stream.
func WriteNAR(w io.Writer, root *NARNode) error {
	if root == nil {
		return fmt.Errorf("nar: nil root node")
	}
	cw := &narCountingWriter{w: w}
	if err := writeNARString(cw.w, "nix-archive-1"); err != nil {
		return err
	}
	return writeNARNode(cw.w, root)
}

func writeNARNode(w io.Writer, node *NARNode) error {
	if err := writeNARString(w, "("); err != nil {
		return err
	}
	if err := writeNARString(w, "type"); err != nil {
		return err
	}
	switch node.Kind {
	case NARRegular:
		if err := writeNARString(w, "regular"); err != nil {
			return err
		}
		if node.Executable {
			if err := writeNARString(w, "executable"); err != nil {
				return err
			}
			if err := writeNARString(w, ""); err != nil {
				return err
			}
		}
		if err := writeNARString(w, "contents"); err != nil {
			return err
		}
		if err := writeNARBytes(w, node.Data); err != nil {
			return err
		}
	case NARSymlink:
		if err := writeNARString(w, "symlink"); err != nil {
			return err
		}
		if err := writeNARString(w, "target"); err != nil {
			return err
		}
		if err := writeNARString(w, node.Target); err != nil {
			return err
		}
	case NARDirectory:
		if err := writeNARString(w, "directory"); err != nil {
			return err
		}
		names := make([]string, 0, len(node.Entries))
		for name := range node.Entries {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if err := validateNARName(name); err != nil {
				return err
			}
			if err := writeNARString(w, "entry"); err != nil {
				return err
			}
			if err := writeNARString(w, "("); err != nil {
				return err
			}
			if err := writeNARString(w, "name"); err != nil {
				return err
			}
			if err := writeNARString(w, name); err != nil {
				return err
			}
			if err := writeNARString(w, "node"); err != nil {
				return err
			}
			if err := writeNARNode(w, node.Entries[name]); err != nil {
				return err
			}
			if err := writeNARString(w, ")"); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("nar: unknown node kind %d", node.Kind)
	}
	return writeNARString(w, ")")
}

func writeNARString(w io.Writer, s string) error {
	return writeNARBytes(w, []byte(s))
}

func writeNARBytes(w io.Writer, b []byte) error {
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(b)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	if rem := len(b) % 8; rem != 0 {
		var zeros [8]byte
		if _, err := w.Write(zeros[:8-rem]); err != nil {
			return err
		}
	}
	return nil
}
