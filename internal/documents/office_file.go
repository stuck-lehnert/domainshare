package documents

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/stuck-lehnert/domainshare/internal/directory"
	"golang.org/x/sys/unix"
)

const OfficeMaxBytes = 100 << 20

var ErrOfficeConflict = errors.New("office file changed or is locked")

// OfficeACL prepares the Samba ACL of a staged inode before it is published.
// folderID is the managed Data folder ID. Private files use native ACLs.
type OfficeACL func(context.Context, string, *os.File) error

type OfficeFile struct {
	Document
	Writable bool
	File     *os.File
	source   Source
	info     stat
}

func (service Service) OpenOffice(ctx context.Context, identity directory.Identity, id string) (OfficeFile, error) {
	row, source, err := service.authorizedDocument(ctx, identity, id, false)
	if err != nil {
		return OfficeFile{}, err
	}
	file, info, err := openFile(source.root, row.Path, source.owner)
	if err != nil {
		return OfficeFile{}, err
	}
	row.Size = info.Size
	row.Modified = float64(info.Mtim.Sec) + float64(info.Mtim.Nsec)/1e9
	row.fingerprint = fingerprint(info)
	return OfficeFile{Document: row.public(source), Writable: source.write && owned(info.Mode, info.Uid, source.owner, 0o600) && info.Nlink == 1,
		File: file, source: source, info: info}, nil
}

func (file OfficeFile) ModifiedTime() time.Time {
	return time.Unix(file.info.Mtim.Sec, file.info.Mtim.Nsec).UTC()
}

func (file OfficeFile) officeParent() (*os.File, string, error) {
	parts, err := pathParts(file.Path)
	if err != nil || len(parts) == 0 {
		return nil, "", os.ErrNotExist
	}
	parent, _, err := openDirectory(file.source.root, parts[:len(parts)-1], file.source.owner)
	return parent, parts[len(parts)-1], err
}

func officeTemp(parent *os.File) (*os.File, string, error) {
	var nonce [16]byte
	rand.Read(nonce[:])
	name := "~$domainshare-" + hex.EncodeToString(nonce[:]) + ".tmp"
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, "", err
	}
	return os.NewFile(uintptr(fd), name), name, nil
}

func (file OfficeFile) prepareOfficeACL(ctx context.Context, target *os.File, acl OfficeACL) error {
	if file.source.Kind != "data" {
		return nil
	}
	if acl == nil {
		return errors.New("managed Samba ACL writer unavailable")
	}
	return acl(ctx, strings.TrimPrefix(file.SourceID, "data:"), target)
}

func sameOfficeEntry(parent *os.File, name string, info stat, exact bool) bool {
	var current unix.Stat_t
	if unix.Fstatat(int(parent.Fd()), name, &current, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false
	}
	return current.Dev == info.Dev && current.Ino == info.Ino && current.Size == info.Size &&
		current.Mtim == info.Mtim && (!exact || current.Ctim == info.Ctim)
}

// Replace atomically publishes a complete Office file. The previously opened
// inode is compared before and after the exchange, so an unrelated replacement
// is not silently discarded even if its rename races with publication.
func (file OfficeFile) Replace(ctx context.Context, content io.Reader, lock *OfficeLock, acl OfficeACL) (string, error) {
	if !file.Writable || lock == nil || !lock.Matches(file) {
		return "", ErrOfficeConflict
	}
	parent, name, err := file.officeParent()
	if err != nil {
		return "", err
	}
	defer parent.Close()
	stage, temporary, err := officeTemp(parent)
	if err != nil {
		return "", err
	}
	defer stage.Close()
	parentFD := int(parent.Fd())
	removeStage := true
	defer func() {
		if removeStage {
			_ = unix.Unlinkat(parentFD, temporary, 0)
		}
	}()

	size, err := io.Copy(stage, io.LimitReader(content, OfficeMaxBytes+1))
	if err != nil {
		return "", err
	}
	if size == 0 || size > OfficeMaxBytes {
		return "", errors.New("invalid Office save size")
	}
	if err := validateOfficeArchive(stage, size, file.Extension); err != nil {
		return "", err
	}
	if err := stage.Chown(int(file.info.Uid), int(file.info.Gid)); err != nil {
		return "", err
	}
	if err := stage.Chmod(os.FileMode(file.info.Mode & 0o777)); err != nil {
		return "", err
	}
	if err := copyOfficeAttributes(file.File, stage); err != nil {
		return "", err
	}
	if err := file.prepareOfficeACL(ctx, stage, acl); err != nil {
		return "", err
	}
	if err := stage.Sync(); err != nil {
		return "", err
	}
	staged, err := fdStat(int(stage.Fd()))
	if err != nil {
		return "", err
	}
	newGuard, err := guardOfficeFile(stage)
	if err != nil {
		return "", err
	}
	defer func() {
		if newGuard != nil {
			_ = newGuard.Close()
		}
	}()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !sameOfficeEntry(parent, name, file.info, true) || !lock.Matches(file) {
		return "", ErrOfficeConflict
	}
	if err := unix.Renameat2(parentFD, temporary, parentFD, name, unix.RENAME_EXCHANGE); err != nil {
		return "", err
	}
	if !sameOfficeEntry(parent, temporary, file.info, false) {
		// If another writer already replaced our stage, retain the displaced
		// inode for recovery instead of deleting either writer's data.
		if !sameOfficeEntry(parent, name, staged, false) ||
			unix.Renameat2(parentFD, temporary, parentFD, name, unix.RENAME_EXCHANGE) != nil {
			removeStage = false
		}
		return "", ErrOfficeConflict
	}
	published, err := fdStat(int(stage.Fd()))
	if err != nil {
		removeStage = false
		return "", err
	}
	_ = lock.current.Close()
	lock.current, lock.info = newGuard, published
	newGuard = nil
	if err := parent.Sync(); err != nil {
		removeStage = false
		return "", err
	}
	row := catalogRow{fingerprint: fingerprint(published)}
	return row.public(file.source).Version, nil
}

func validateOfficeArchive(file *os.File, size int64, extension string) error {
	var expected string
	switch extension {
	case "docx":
		expected = "word/document.xml"
	case "xlsx":
		expected = "xl/workbook.xml"
	case "pptx":
		expected = "ppt/presentation.xml"
	case "odt", "ods", "odp":
		expected = "content.xml"
	default:
		return errors.New("unsupported Office save format")
	}
	archive, err := zip.NewReader(file, size)
	if err != nil {
		return err
	}
	for _, entry := range archive.File {
		if entry.Name == expected && !entry.FileInfo().IsDir() {
			return nil
		}
	}
	return errors.New("Office save did not contain the expected document format")
}

func copyOfficeAttributes(source, target *os.File) error {
	from, to := int(source.Fd()), int(target.Fd())
	n, err := unix.Flistxattr(from, nil)
	if errors.Is(err, unix.ENOTSUP) {
		return nil
	}
	if err != nil || n == 0 {
		return err
	}
	names := make([]byte, n)
	n, err = unix.Flistxattr(from, names)
	if err != nil {
		return err
	}
	for name := range strings.SplitSeq(string(names[:n]), "\x00") {
		if name == "" {
			continue
		}
		size, err := unix.Fgetxattr(from, name, nil)
		if err != nil {
			return err
		}
		value := make([]byte, size)
		size, err = unix.Fgetxattr(from, name, value)
		if err != nil {
			return err
		}
		if err := unix.Fsetxattr(to, name, value[:size], 0); err != nil {
			return err
		}
	}
	return nil
}
