package documents

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const officeOwnerAttribute = "user.domainshare-office-owner"

// OfficeLock holds the file and its Office/LibreOffice owner files for one
// co-editing session. The caller serializes access and closes it on expiry.
type OfficeLock struct {
	parent  *os.File
	current *os.File
	markers []officeMarker
	info    stat
}

type officeMarker struct {
	file *os.File
	info stat
}

func (file OfficeFile) Lock(ctx context.Context, acl OfficeACL) (*OfficeLock, error) {
	if !file.Writable {
		return nil, os.ErrPermission
	}
	parent, name, err := file.officeParent()
	if err != nil {
		return nil, err
	}
	lock := &OfficeLock{parent: parent, info: file.info}
	complete := false
	defer func() {
		if !complete {
			lock.Close()
		}
	}()

	lock.current, err = guardOfficeFile(file.File)
	if err != nil {
		return nil, err
	}
	msoName, msoBody := officeOwnerFile(name, file.Extension)
	for _, marker := range []struct {
		name string
		body []byte
	}{
		{msoName, msoBody},
		{libreOfficeOwnerName(name), []byte(fmt.Sprintf("DomainShare,DomainShare,DomainShare,%s,;", time.Now().Format("02.01.2006 15:04")))},
	} {
		created, err := file.makeOfficeMarker(ctx, parent, marker.name, marker.body, acl)
		if err != nil {
			return nil, err
		}
		info, err := fdStat(int(created.Fd()))
		if err != nil {
			_ = created.Close()
			return nil, err
		}
		lock.markers = append(lock.markers, officeMarker{file: created, info: info})
	}
	if !sameOfficeEntry(parent, name, file.info, true) {
		return nil, ErrOfficeConflict
	}
	complete = true
	return lock, nil
}

// CanAcquireOfficeLock checks the same native locks that Lock checks, without
// publishing owner files or removing a stale DomainShare marker.
func (file OfficeFile) CanAcquireOfficeLock() bool {
	if !file.Writable {
		return false
	}
	parent, name, err := file.officeParent()
	if err != nil {
		return false
	}
	defer parent.Close()
	guard, err := guardOfficeFile(file.File)
	if err != nil {
		return false
	}
	defer guard.Close()
	msoName, _ := officeOwnerFile(name, file.Extension)
	for _, markerName := range []string{msoName, libreOfficeOwnerName(name)} {
		marker, err := reclaimableOfficeMarker(parent, markerName)
		if err != nil {
			return false
		}
		if marker.file != nil {
			_ = marker.file.Close()
		}
	}
	return sameOfficeEntry(parent, name, file.info, true)
}

func guardOfficeFile(file *os.File) (*os.File, error) {
	// Reopen the pinned inode on a separate open description. Closing the
	// guard must release both locks even while the caller still has file open.
	fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		// Use a shared byte-range lock so native readers remain compatible and
		// writers using exclusive POSIX record locks see the conflict.
		err = unix.FcntlFlock(uintptr(fd), unix.F_OFD_SETLK, &unix.Flock_t{Type: unix.F_RDLCK, Whence: unix.SEEK_SET})
	}
	if err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
			return nil, ErrOfficeConflict
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), file.Name()), nil
}

func (file OfficeFile) makeOfficeMarker(ctx context.Context, parent *os.File, name string, body []byte, acl OfficeACL) (*os.File, error) {
	fd := int(parent.Fd())
	existing, err := reclaimableOfficeMarker(parent, name)
	if err != nil {
		return nil, err
	}
	if existing.file != nil {
		defer existing.file.Close()
		if !sameOfficeEntry(parent, name, existing.info, true) || unix.Unlinkat(fd, name, 0) != nil {
			return nil, ErrOfficeConflict
		}
	}

	marker, temporary, err := officeTemp(parent)
	if err != nil {
		return nil, err
	}
	defer unix.Unlinkat(fd, temporary, 0)
	defer marker.Close()
	if _, err := marker.Write(body); err != nil {
		return nil, err
	}
	if err := marker.Chmod(0o644); err != nil {
		return nil, err
	}
	if err := file.prepareOfficeACL(ctx, marker, acl); err != nil {
		return nil, err
	}
	if err := unix.Fsetxattr(int(marker.Fd()), officeOwnerAttribute, []byte{1}, unix.XATTR_CREATE); err != nil {
		return nil, err
	}
	if err := unix.Flock(int(marker.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	duplicate, err := unix.FcntlInt(marker.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Renameat2(fd, temporary, fd, name, unix.RENAME_NOREPLACE); err != nil {
		_ = unix.Close(duplicate)
		if errors.Is(err, unix.EEXIST) {
			return nil, ErrOfficeConflict
		}
		return nil, err
	}
	return os.NewFile(uintptr(duplicate), name), nil
}

// Only our markers are reclaimable, and only once their owner process has
// released the descriptor, including after a crash or restart.
func reclaimableOfficeMarker(parent *os.File, name string) (officeMarker, error) {
	if len(name) > 255 {
		return officeMarker{}, ErrOfficeConflict
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return officeMarker{}, nil
	}
	if err != nil {
		return officeMarker{}, ErrOfficeConflict
	}
	info, statErr := fdStat(fd)
	var attribute [1]byte
	n, attrErr := unix.Fgetxattr(fd, officeOwnerAttribute, attribute[:])
	stale := statErr == nil && info.Mode&unix.S_IFMT == unix.S_IFREG && info.Uid == uint32(os.Geteuid()) &&
		attrErr == nil && n == 1 && attribute[0] == 1 && unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) == nil
	if !stale || !sameOfficeEntry(parent, name, info, true) {
		_ = unix.Close(fd)
		return officeMarker{}, ErrOfficeConflict
	}
	return officeMarker{file: os.NewFile(uintptr(fd), name), info: info}, nil
}

func libreOfficeOwnerName(name string) string { return ".~lock." + name + "#" }

// Matches reports whether the lock still protects this version of the file.
func (lock *OfficeLock) Matches(file OfficeFile) bool {
	if fingerprint(lock.info) != fingerprint(file.info) {
		return false
	}
	for _, marker := range lock.markers {
		if !sameOfficeEntry(lock.parent, marker.file.Name(), marker.info, true) {
			return false
		}
	}
	return true
}

func (lock *OfficeLock) Close() {
	for _, marker := range lock.markers {
		if sameOfficeEntry(lock.parent, marker.file.Name(), marker.info, true) {
			_ = unix.Unlinkat(int(lock.parent.Fd()), marker.file.Name(), 0)
		}
		_ = marker.file.Close()
	}
	if lock.current != nil {
		_ = lock.current.Close()
	}
	_ = lock.parent.Close()
}

// The owner file layout and Word name truncation are interoperable with
// Microsoft Office and LibreOffice (whose MSODocumentLockFile documents both).
func officeOwnerFile(name, extension string) (string, []byte) {
	word := extension == "docx" || extension == "odt"
	if word {
		stem := []rune(strings.TrimSuffix(name, filepath.Ext(name)))
		if len(stem) >= 8 {
			name = string(stem[2:]) + filepath.Ext(name)
		} else if len(stem) == 7 {
			name = string(stem[1:]) + filepath.Ext(name)
		}
	}
	const owner = "DomainShare"
	length, unicodeOffset := 165, 55
	if word {
		length, unicodeOffset = 162, 54
	}
	body := make([]byte, length)
	body[0] = byte(len(owner))
	copy(body[1:], owner)
	if !word {
		for i := 1 + len(owner); i < unicodeOffset; i++ {
			body[i] = ' '
		}
		if extension == "pptx" || extension == "odp" {
			body[len(owner)+1] = 0
		}
	}
	body[unicodeOffset] = byte(len(owner))
	for i := range len(owner) {
		body[unicodeOffset+2+i*2] = owner[i]
	}
	if !word {
		for i := unicodeOffset + 2 + len(owner)*2; i < len(body); i += 2 {
			body[i] = ' '
		}
	}
	return "~$" + name, body
}
