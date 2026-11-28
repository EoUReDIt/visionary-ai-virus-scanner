package defs

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/EoUReDIt/visionary-ai-virus-scanner/internal/config"
)

// sourcePath is where a source's definitions file lives.
func sourcePath(s Source) string {
	switch s.Kind {
	case "hashes":
		return dir("hashes", s.Name+".vdb")
	case "yara":
		return dir("rules", s.Name+".yar")
	case "certs":
		return dir("certs", s.Name+".txt")
	}
	return ""
}

// prevPath is where the previous version of a source is kept for rollback.
func prevPath(s Source) string {
	p := sourcePath(s)
	if p == "" {
		return ""
	}
	return dir("prev", filepath.Base(filepath.Dir(p)), filepath.Base(p))
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return config.WriteAtomic(to, b, 0o644)
}

// keepPrevious saves the file of an existing source of the same name, so an
// import that replaces it can be rolled back. It returns that source (with no
// nested history) or nil when there is nothing to keep.
func keepPrevious(name string) *Source {
	for _, s := range LoadManifest().Sources {
		if s.Name != name {
			continue
		}
		pp := prevPath(s)
		if pp == "" || copyFile(sourcePath(s), pp) != nil {
			return nil
		}
		s.Previous = nil
		return &s
	}
	return nil
}

// Rollback puts back the version of a source that its last import replaced.
func Rollback(name string) (Source, error) {
	m := LoadManifest()
	for i, s := range m.Sources {
		if s.Name != name {
			continue
		}
		if s.Previous == nil {
			return s, fmt.Errorf("source %q has no earlier version to roll back to", name)
		}
		prev := *s.Previous
		pp := prevPath(prev)
		if _, err := os.Stat(pp); err != nil {
			return s, fmt.Errorf("the earlier version of %q is no longer on disk", name)
		}
		if s.Kind != prev.Kind {
			removeFiles(s)
		}
		if err := copyFile(pp, sourcePath(prev)); err != nil {
			return s, err
		}
		_ = os.Remove(pp)
		prev.Previous = nil
		m.Sources[i] = prev
		m.Revision++
		return prev, saveManifest(m)
	}
	return Source{}, fmt.Errorf("no definitions source named %q", name)
}

// VerifySHA256 checks a file against an expected SHA-256 (hex, any case).
func VerifySHA256(path, want string) error {
	want = strings.ToLower(strings.TrimSpace(want))
	if len(want) != 64 || !isHex(want) {
		return errors.New("--sha256 must be 64 hex characters")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch: file is %s, expected %s", got, want)
	}
	return nil
}

// ---- export / restore ----

var restorable = regexp.MustCompile(`^(manifest\.json|(hashes|rules|certs)/[a-z0-9][a-z0-9._-]*)$`)

// Export writes the whole definitions store (manifest and every source file)
// into a zip, as a backup or to move definitions to another PC.
func Export(zipPath string) (int, error) {
	m := LoadManifest()
	out, err := os.Create(zipPath)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	zw := zip.NewWriter(out)
	add := func(name string, b []byte) error {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := add("manifest.json", mb); err != nil {
		return 0, err
	}
	n := 0
	for _, s := range m.Sources {
		p := sourcePath(s)
		b, err := os.ReadFile(p)
		if err != nil {
			continue // a source whose file is gone is left out
		}
		if err := add(filepath.Base(filepath.Dir(p))+"/"+filepath.Base(p), b); err != nil {
			return n, err
		}
		n++
	}
	return n, zw.Close()
}

// Restore replaces the definitions store with an exported zip. Only the
// manifest and files in hashes/, rules/ and certs/ with plain names are read;
// anything else in the zip is ignored.
func Restore(zipPath string) (int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, fmt.Errorf("cannot read zip: %w", err)
	}
	defer zr.Close()
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		if restorable.MatchString(f.Name) && f.UncompressedSize64 <= maxZipEntry {
			files[f.Name] = f
		}
	}
	mf := files["manifest.json"]
	if mf == nil {
		return 0, errors.New("not a Visionary definitions export (no manifest.json)")
	}
	read := func(f *zip.File) ([]byte, error) {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, maxZipEntry+1))
		if err == nil && int64(len(b)) > maxZipEntry {
			err = errors.New("entry too large")
		}
		return b, err
	}
	mb, err := read(mf)
	if err != nil {
		return 0, err
	}
	var nm Manifest
	if err := json.Unmarshal(mb, &nm); err != nil {
		return 0, fmt.Errorf("manifest.json is not valid: %w", err)
	}
	old := LoadManifest()
	kept := nm.Sources[:0]
	n := 0
	for _, s := range nm.Sources {
		s.Name = cleanName(s.Name)
		s.Previous = nil // history does not travel between machines
		p := sourcePath(s)
		f := files[filepath.Base(filepath.Dir(p))+"/"+filepath.Base(p)]
		if p == "" || f == nil {
			continue
		}
		b, err := read(f)
		if err != nil {
			return n, err
		}
		if err := config.WriteAtomic(p, b, 0o644); err != nil {
			return n, err
		}
		kept = append(kept, s)
		n++
	}
	nm.Sources = kept
	keep := map[string]bool{}
	for _, s := range kept {
		keep[sourcePath(s)] = true
	}
	for _, s := range old.Sources { // drop sources the backup does not have
		if p := sourcePath(s); p != "" && !keep[p] {
			removeFiles(s)
		}
	}
	nm.Revision = old.Revision + 1
	return n, saveManifest(nm)
}
