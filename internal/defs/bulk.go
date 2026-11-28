package defs

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxBulkFiles = 1000 // files imported by one folder/zip import
	maxZipEntry  = maxDownload
)

// ImportOutcome is the result for one file of a bulk import.
type ImportOutcome struct {
	File   string `json:"file"`
	Source Source `json:"source"`
	Error  string `json:"error,omitempty"`
}

// importable lists the extensions a folder or zip import picks up.
var importable = map[string]bool{
	".txt": true, ".csv": true, ".tsv": true, ".list": true, ".hash": true, ".hashes": true,
	".yar": true, ".yara": true, ".rule": true, ".rules": true, ".certs": true,
	".cvd": true, ".cld": true,
}

func isImportable(name string) bool { return importable[strings.ToLower(filepath.Ext(name))] }

// ImportMany imports a single file, every importable file under a folder, or
// every importable entry of a .zip. For several files, name (if given) becomes
// a prefix; names that would collide get -2, -3 ... Per-file failures are
// reported in the outcomes, not as an error, so one bad file does not stop
// the rest.
func ImportMany(path, name, kind string) ([]ImportOutcome, error) {
	return bulk(path, name, kind, true)
}

// CheckMany is ImportMany as a dry run: it parses everything and stores nothing.
func CheckMany(path, name, kind string) ([]ImportOutcome, error) {
	return bulk(path, name, kind, false)
}

func bulk(path, name, kind string, commit bool) ([]ImportOutcome, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	switch {
	case st.IsDir():
		return importDir(path, name, kind, commit)
	case strings.EqualFold(filepath.Ext(path), ".zip"):
		return importZip(path, name, kind, commit)
	}
	src, err := importFile(path, name, kind, "", "", commit)
	return []ImportOutcome{outcome(filepath.Base(path), src, err)}, nil
}

func outcome(file string, src Source, err error) ImportOutcome {
	o := ImportOutcome{File: file, Source: src}
	if err != nil {
		o.Error = err.Error()
	}
	return o
}

// batchNamer gives each file of a batch a distinct source name.
type batchNamer struct {
	prefix string
	used   map[string]bool
}

func (b *batchNamer) next(file string) string {
	base := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	if b.prefix != "" {
		base = b.prefix + "-" + base
	}
	n := cleanName(base)
	cand := n
	for i := 2; b.used[cand]; i++ {
		cand = fmt.Sprintf("%s-%d", n, i)
	}
	b.used[cand] = true
	return cand
}

func importDir(root, name, kind string, commit bool) ([]ImportOutcome, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow links out of the chosen folder
		}
		if d.IsDir() {
			if p != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if isImportable(d.Name()) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no importable definition files found in that folder (looked for .txt .csv .yar .yara .rules .certs .cvd .cld)")
	}
	if len(files) > maxBulkFiles {
		return nil, fmt.Errorf("%d files found; a single import is limited to %d", len(files), maxBulkFiles)
	}
	nm := &batchNamer{prefix: name, used: map[string]bool{}}
	var out []ImportOutcome
	for _, f := range files {
		rel, _ := filepath.Rel(root, f)
		src, err := importFile(f, nm.next(f), kind, "", "", commit)
		out = append(out, outcome(rel, src, err))
	}
	return out, nil
}

func importZip(path, name, kind string, commit bool) ([]ImportOutcome, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read zip: %w", err)
	}
	defer zr.Close()
	var entries []*zip.File
	for _, f := range zr.File {
		if !f.FileInfo().IsDir() && isImportable(f.Name) {
			entries = append(entries, f)
		}
	}
	if len(entries) == 0 {
		return nil, errors.New("no importable definition files found in that zip")
	}
	if len(entries) > maxBulkFiles {
		return nil, fmt.Errorf("%d files in the zip; a single import is limited to %d", len(entries), maxBulkFiles)
	}
	if err := os.MkdirAll(dir("tmp"), 0o755); err != nil {
		return nil, err
	}
	nm := &batchNamer{prefix: name, used: map[string]bool{}}
	var out []ImportOutcome
	for _, e := range entries {
		src, err := importZipEntry(e, nm.next(e.Name), kind, commit)
		out = append(out, outcome(e.Name, src, err))
	}
	return out, nil
}

// importZipEntry spools one entry to a temp file (never to the entry's own
// path, so a hostile "../x" name cannot write anywhere) and imports it.
func importZipEntry(e *zip.File, name, kind string, commit bool) (Source, error) {
	if e.UncompressedSize64 > maxZipEntry {
		return Source{}, fmt.Errorf("entry is larger than the %d MB limit", maxZipEntry>>20)
	}
	rc, err := e.Open()
	if err != nil {
		return Source{}, err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp(dir("tmp"), "zip-*")
	if err != nil {
		return Source{}, err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(rc, maxZipEntry+1)) // the header size can lie
	tmp.Close()
	if err != nil {
		return Source{}, err
	}
	if n > maxZipEntry {
		return Source{}, fmt.Errorf("entry is larger than the %d MB limit", maxZipEntry>>20)
	}
	return importFile(tmp.Name(), name, kind, filepath.Base(e.Name), "", commit)
}
