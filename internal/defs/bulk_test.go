package defs

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const h1 = "44d88612fea8a8f36de82e1278abb02f"
const h2 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

func setup(t *testing.T) string {
	t.Helper()
	t.Setenv("VISIONARY_HOME", t.TempDir())
	return t.TempDir()
}

func TestImportManyFolder(t *testing.T) {
	root := setup(t)
	os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	os.MkdirAll(filepath.Join(root, ".hidden"), 0o755)
	os.WriteFile(filepath.Join(root, "a.txt"), []byte(h1+"\n"), 0o644)
	os.WriteFile(filepath.Join(root, "sub", "a.txt"), []byte(h2+"\n"), 0o644) // same base name
	os.WriteFile(filepath.Join(root, "bad.txt"), []byte("not a hash\n"), 0o644)
	os.WriteFile(filepath.Join(root, ".hidden", "x.txt"), []byte(h1+"\n"), 0o644)
	os.WriteFile(filepath.Join(root, "readme.md"), []byte("hi"), 0o644)

	outs, err := ImportMany(root, "pack", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(outs) != 3 {
		t.Fatalf("want 3 files (hidden dir and .md ignored), got %d: %+v", len(outs), outs)
	}
	names, failed := map[string]bool{}, 0
	for _, o := range outs {
		if o.Error != "" {
			failed++
			continue
		}
		names[o.Source.Name] = true
	}
	if failed != 1 || len(names) != 2 {
		t.Fatalf("want 1 failed and 2 distinct names, got failed=%d names=%v", failed, names)
	}
	for n := range names {
		if !strings.HasPrefix(n, "pack-") {
			t.Fatalf("name %q lacks prefix", n)
		}
	}
}

func TestImportManyZipAndEmpty(t *testing.T) {
	root := setup(t)
	zp := filepath.Join(root, "feed.zip")
	f, _ := os.Create(zp)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("../../evil/hashes.txt") // hostile path must not be used
	w.Write([]byte(h1 + "\n"))
	w, _ = zw.Create("notes.md")
	w.Write([]byte("x"))
	zw.Close()
	f.Close()

	outs, err := ImportMany(zp, "", "")
	if err != nil || len(outs) != 1 || outs[0].Error != "" || outs[0].Source.Count != 1 {
		t.Fatalf("zip import: %v %+v", err, outs)
	}
	if _, err := os.Stat(filepath.Join(root, "..", "..", "evil")); err == nil {
		t.Fatal("zip entry path was used on disk")
	}

	empty := t.TempDir()
	if _, err := ImportMany(empty, "", ""); err == nil {
		t.Fatal("empty folder must error")
	}
}

func TestCheckStoresNothing(t *testing.T) {
	root := setup(t)
	f := filepath.Join(root, "x.txt")
	os.WriteFile(f, []byte(h1+"\n"+h2+"\nnot-a-hash\n"), 0o644)

	src, err := Check(f, "", "", "")
	if err != nil || src.Count != 2 || src.Skipped != 1 {
		t.Fatalf("check: %v %+v", err, src)
	}
	if n := len(LoadManifest().Sources); n != 0 {
		t.Fatalf("check changed the manifest: %d sources", n)
	}
	if _, err := os.Stat(dir("hashes", src.Name+".vdb")); err == nil {
		t.Fatal("check wrote a definitions file")
	}
	outs, err := CheckMany(root, "", "")
	if err != nil || len(outs) != 1 || outs[0].Source.Count != 2 {
		t.Fatalf("checkmany: %v %+v", err, outs)
	}
	if _, err := Import(f, "", "", "", ""); err != nil || len(LoadManifest().Sources) != 1 {
		t.Fatalf("real import after check must still store: %v", err)
	}
}

func TestSkipReasons(t *testing.T) {
	root := setup(t)
	f := filepath.Join(root, "h.txt")
	os.WriteFile(f, []byte(h1+"\njunk\nmore junk\n"), 0o644)
	src, err := Check(f, "", "", "")
	if err != nil || src.Skipped != 2 || src.SkipReasons[reasonNoHash] != 2 {
		t.Fatalf("hash skips: %v %+v", err, src)
	}

	y := filepath.Join(root, "r.yar")
	os.WriteFile(y, []byte("rule ok { strings: $a = \"abc\" condition: $a }\nrule broken { condition: \n"), 0o644)
	src, err = Check(y, "", "", "")
	if err != nil || src.Count != 1 || src.Skipped != 1 || len(src.SkipReasons) != 1 {
		t.Fatalf("yara skips: %v %+v", err, src)
	}

	m := map[string]int{}
	for i := 0; i < maxReasons+5; i++ {
		addReason(m, string(rune('a'+i)), 1)
	}
	if len(m) != maxReasons+1 || m["other"] != 5 {
		t.Fatalf("reason cap: %v", m)
	}
	if _, err := Import(f, "", "", "", ""); err != nil || LoadManifest().Sources[0].SkipReasons[reasonNoHash] != 2 {
		t.Fatalf("reasons must persist in the manifest: %v", err)
	}
}
