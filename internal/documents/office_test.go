package documents

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func officeTestArchive(t *testing.T, data string) []byte {
	t.Helper()
	var bytes bytes.Buffer
	archive := zip.NewWriter(&bytes)
	entry, err := archive.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, data); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.Bytes()
}

func TestOfficeManagedEditPreservesAccessAndLocks(t *testing.T) {
	fixture := makeDocumentFixture(t)
	fixture.openCatalog(t)
	index := fixture.indexer()
	ctx := t.Context()
	sources, _, err := index.refreshSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := sources["data:id-a"]
	const name = "Document123.docx"
	path := filepath.Join(source.root, name)
	original := officeTestArchive(t, "original")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := discoverFile(ctx, fixture.Catalog, source, name, 0); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := fixture.Catalog.QueryRow(`SELECT id FROM documents WHERE name=?`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	grants := func(level int) {
		t.Helper()
		if _, err := fixture.Policy.Exec(`UPDATE folder_permissions SET level=? WHERE folderId='id-a'`, level); err != nil {
			t.Fatal(err)
		}
	}
	file, err := fixture.OpenOffice(ctx, fixture.identity, id)
	if err != nil || file.Writable {
		t.Fatalf("read-only permission: writable=%v err=%v", file.Writable, err)
	}
	file.File.Close()
	grants(2)
	open := func() OfficeFile {
		t.Helper()
		file, err := fixture.OpenOffice(ctx, fixture.identity, id)
		if err != nil || !file.Writable {
			t.Fatalf("edit permission: writable=%v err=%v", file.Writable, err)
		}
		t.Cleanup(func() { _ = file.File.Close() })
		return file
	}
	file = open()
	var prepared int
	acl := func(_ context.Context, folder string, target *os.File) error {
		if folder != "id-a" || target == nil {
			t.Fatalf("prepare ACL for %q: %v", folder, target)
		}
		prepared++
		return nil
	}
	wordOwner := filepath.Join(source.root, "~$cument123.docx")
	libreOwner := filepath.Join(source.root, ".~lock."+name+"#")
	const nativeOwner = "native desktop owner file"
	if err := os.WriteFile(wordOwner, []byte(nativeOwner), 0o600); err != nil {
		t.Fatal(err)
	}
	if file.CanAcquireOfficeLock() {
		t.Fatal("foreign Office owner file was ignored by the read-only check")
	}
	if _, err := file.Lock(ctx, acl); !errors.Is(err, ErrOfficeConflict) {
		t.Fatalf("native lock was ignored: %v", err)
	}
	if data, err := os.ReadFile(wordOwner); err != nil || string(data) != nativeOwner {
		t.Fatalf("native owner file changed: %q (%v)", data, err)
	}
	if err := os.Remove(wordOwner); err != nil {
		t.Fatal(err)
	}
	if !file.CanAcquireOfficeLock() {
		t.Fatal("file still appeared locked after removing the foreign owner file")
	}
	lock, err := file.Lock(ctx, acl)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if lock != nil {
			lock.Close()
		}
	}()
	if data, err := os.ReadFile(wordOwner); err != nil || len(data) != 162 || !bytes.Contains(data, []byte("DomainShare")) {
		t.Fatalf("invalid Word owner file: %q (%v)", data, err)
	}
	if _, err := os.Stat(libreOwner); err != nil {
		t.Fatal(err)
	}
	if _, err := open().Lock(ctx, acl); !errors.Is(err, ErrOfficeConflict) {
		t.Fatalf("second lock acquisition: %v", err)
	}
	saved := officeTestArchive(t, "coedited")
	version, err := file.Replace(ctx, bytes.NewReader(saved), lock, acl)
	if err != nil || version == file.Version || prepared != 3 {
		t.Fatalf("save version=%q acl calls=%d err=%v", version, prepared, err)
	}
	if contents, err := os.ReadFile(path); err != nil || !bytes.Equal(contents, saved) {
		t.Fatalf("save contents mismatch: %v", err)
	}
	file = open()
	if file.Version != version {
		t.Fatalf("saved version unavailable before re-index: %q", file.Version)
	}
	external := officeTestArchive(t, "external modification")
	if err := os.WriteFile(path, external, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Replace(ctx, bytes.NewReader(saved), lock, acl); !errors.Is(err, ErrOfficeConflict) {
		t.Fatalf("external edit was not detected: %v", err)
	}
	if contents, err := os.ReadFile(path); err != nil || !bytes.Equal(contents, external) {
		t.Fatalf("external modification was overwritten: %v", err)
	}
	lock.Close()
	lock = nil
	for _, marker := range []string{wordOwner, libreOwner} {
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("owner file remained after close: %v", err)
		}
	}
	grants(0)
	if _, err := fixture.OpenOffice(ctx, fixture.identity, id); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revoked Office file remained available: %v", err)
	}
}
