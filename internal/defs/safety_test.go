package defs

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestRollbackRestoresPreviousVersion(t *testing.T) {
	root := setup(t)
	f := filepath.Join(root, "feed.txt")
	os.WriteFile(f, []byte(h1+"\n"), 0o644)
	if _, err := Import(f, "feed", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := Rollback("feed"); err == nil {
		t.Fatal("first import has nothing to roll back to")
	}
	os.WriteFile(f, []byte(h1+"\n"+h2+"\n"), 0o644)
	src, _ := Import(f, "feed", "", "", "")
	if src.Count != 2 || src.Previous == nil || src.Previous.Count != 1 {
		t.Fatalf("second import should record the first: %+v", src)
	}
	back, err := Rollback("feed")
	if err != nil || back.Count != 1 || back.Previous != nil {
		t.Fatalf("rollback: %v %+v", err, back)
	}
	db, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	d1, _ := hex.DecodeString(h1)
	d2, _ := hex.DecodeString(h2)
	if _, _, ok := db.LookupHash(d1); !ok {
		t.Fatal("old hash must match after rollback")
	}
	if _, _, ok := db.LookupHash(d2); ok {
		t.Fatal("new hash must be gone after rollback")
	}
	if _, err := Rollback("feed"); err == nil {
		t.Fatal("history is one level deep")
	}
}

func TestVerifySHA256(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x")
	os.WriteFile(f, []byte("abc"), 0o644)
	sum := sha256.Sum256([]byte("abc"))
	good := hex.EncodeToString(sum[:])
	if err := VerifySHA256(f, good); err != nil {
		t.Fatal(err)
	}
	if err := VerifySHA256(f, "  "+good+"\n"); err != nil {
		t.Fatalf("whitespace should be tolerated: %v", err)
	}
	if VerifySHA256(f, h2) == nil {
		t.Fatal("wrong checksum must fail")
	}
	if VerifySHA256(f, "xyz") == nil {
		t.Fatal("malformed checksum must fail")
	}
}

func TestExportRestoreRoundTrip(t *testing.T) {
	root := setup(t)
	f := filepath.Join(root, "feed.txt")
	os.WriteFile(f, []byte(h1+"\n"), 0o644)
	Import(f, "feed", "", "", "")
	y := filepath.Join(root, "r.yar")
	os.WriteFile(y, []byte("rule ok { strings: $a = \"abc\" condition: $a }\n"), 0o644)
	Import(y, "rules1", "", "", "")

	zp := filepath.Join(root, "backup.zip")
	if n, err := Export(zp); err != nil || n != 2 {
		t.Fatalf("export: %d %v", n, err)
	}
	Remove("feed")
	Import(f, "extra", "", "", "") // a source the backup does not have
	if n, err := Restore(zp); err != nil || n != 2 {
		t.Fatalf("restore: %d %v", n, err)
	}
	names := map[string]bool{}
	for _, s := range LoadManifest().Sources {
		names[s.Name] = true
	}
	if !names["feed"] || !names["rules1"] || names["extra"] {
		t.Fatalf("restored sources wrong: %v", names)
	}
	if _, err := os.Stat(dir("hashes", "extra.vdb")); err == nil {
		t.Fatal("source missing from the backup should be removed")
	}
}

func TestRestoreIgnoresHostileEntries(t *testing.T) {
	root := setup(t)
	zp := filepath.Join(root, "evil.zip")
	out, _ := os.Create(zp)
	zw := zip.NewWriter(out)
	w, _ := zw.Create("manifest.json")
	w.Write([]byte(`{"revision":1,"sources":[{"name":"../../x","kind":"hashes"}]}`))
	w, _ = zw.Create("../../escape.txt")
	w.Write([]byte("x"))
	zw.Close()
	out.Close()
	if n, err := Restore(zp); err != nil || n != 0 {
		t.Fatalf("hostile zip should import nothing: %d %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(root, "..", "..", "escape.txt")); err == nil {
		t.Fatal("zip entry escaped")
	}
	if _, err := Restore(filepath.Join(root, "missing.zip")); err == nil {
		t.Fatal("missing zip must error")
	}
}
