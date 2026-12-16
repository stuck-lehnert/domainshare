package documents

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"unicode"

	"github.com/stuck-lehnert/domainshare/internal/directory"
)

const maxMailAttachments = 2048
const maxAttachmentBytes = 512 << 20

type MailAttachment struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	Downloadable bool   `json:"downloadable"`
	Preview      string `json:"preview,omitempty"`
}

func attachmentFilename(name, mediaType string, id int) string {
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, name))
	if name != "" && name != "." && name != ".." && name != "/" {
		return limitRunes(name, 255)
	}
	suffix := map[string]string{
		"message/rfc822": ".eml", "message/global": ".eml", "application/pdf": ".pdf",
		"image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif", "image/webp": ".webp",
	}[mediaType]
	return fmt.Sprintf("Anhang-%d%s", id, suffix)
}

func mailAttachmentPreview(prefix []byte) string {
	switch kind := http.DetectContentType(prefix); kind {
	case "application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp":
		return kind
	}
	return ""
}

func extractMailAttachments(file *os.File, extension string, requested int, outputPath string) ([]MailAttachment, error) {
	var attachments []MailAttachment
	var selectedError error
	count := 0
	_, err := readMail(file, extension, mailReadOptions{attachment: func(part mailPart) {
		if !part.listed {
			return
		}
		count++
		if count > maxMailAttachments || requested != 0 && requested != count {
			return
		}
		attachment, payload := inspectMailAttachment(part, count)
		if requested != 0 && payload != nil {
			selectedError = writeMailAttachment(outputPath, payload)
		}
		attachments = append(attachments, attachment)
	}})
	if selectedError != nil {
		return nil, selectedError
	}
	if err != nil && len(attachments) == 0 {
		return nil, err
	}
	return attachments, nil
}

func inspectMailAttachment(part mailPart, id int) (MailAttachment, io.Reader) {
	attachment := MailAttachment{ID: id, Name: attachmentFilename(part.name, part.mediaType, id)}
	if part.payload == nil {
		return attachment, nil
	}
	var header [512]byte
	n, err := io.ReadFull(part.payload, header[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return attachment, nil
	}
	attachment.Downloadable = true
	attachment.Preview = mailAttachmentPreview(header[:n])
	return attachment, io.MultiReader(bytes.NewReader(header[:n]), part.payload)
}

// MailAttachments lists or downloads parts using the pinned mail version.
func (service Service) MailAttachments(ctx context.Context, identity directory.Identity, id, version string, attachmentID int) ([]MailAttachment, *os.File, error) {
	if attachmentID < 0 || attachmentID > maxMailAttachments {
		return nil, nil, os.ErrNotExist
	}
	result, file, err := service.runMailExtraction(ctx, identity, id, version, extractionConfig{
		Phase: "mail-attachments", AttachmentID: attachmentID,
	})
	if err != nil {
		return nil, nil, err
	}
	if result.Attachments == nil {
		result.Attachments = []MailAttachment{}
	}
	return result.Attachments, file, nil
}

// MailPreview renders the pinned original, including embeds, independently
// of the full text worker and its queue.
func (service Service) MailPreview(ctx context.Context, identity directory.Identity, id, version string) (*MailView, error) {
	result, _, err := service.runMailExtraction(ctx, identity, id, version, extractionConfig{Phase: "mail-preview"})
	if err != nil {
		return nil, err
	}
	if result.Mail == nil {
		return nil, errors.New("mail preview missing")
	}
	return result.Mail, nil
}

func writeMailAttachment(outputPath string, payload io.Reader) error {
	file, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(file, io.LimitReader(payload, maxAttachmentBytes))
	if copyErr == nil {
		var overflow [1]byte
		if n, err := io.ReadFull(payload, overflow[:]); n != 0 || !errors.Is(err, io.EOF) {
			copyErr = errors.New("attachment exceeds extraction limit or has invalid data")
		}
	}
	return errors.Join(copyErr, file.Close())
}

func (service Service) runMailExtraction(ctx context.Context, identity directory.Identity, id, version string, config extractionConfig) (*extractionResult, *os.File, error) {
	row, source, mailFile, err := service.currentDocument(ctx, identity, id, false)
	if err != nil {
		return nil, nil, err
	}
	defer mailFile.Close()
	if !mailType(row.Extension) || row.public(source).Version != version ||
		row.Size > int64(indexSetting("DOCUMENT_MAX_FILE_MB", 512, 1, 4096))<<20 {
		return nil, nil, os.ErrNotExist
	}
	return runPinnedMailExtraction(ctx, row, mailFile, config)
}

func runPinnedMailExtraction(ctx context.Context, row catalogRow, mailFile *os.File, config extractionConfig) (*extractionResult, *os.File, error) {
	credentials, err := documentCredentials()
	if err != nil {
		return nil, nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	workspace, err := os.MkdirTemp("/tmp", "domainshare-mail-attachment-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(workspace)
	job := extractionJob{workspace: workspace, executable: executable, credentials: credentials, input: mailFile}
	config.Extension, config.Timeout = row.Extension, 30
	if config.Phase == "mail-thumbnail" {
		config.Timeout = 15
	}
	if err := job.stageConfig(config); err != nil {
		return nil, nil, err
	}
	if err := os.Chown(workspace, credentials.uid, credentials.gid); err != nil {
		return nil, nil, err
	}
	result, err := readExtractionResult(workspace, job.run(ctx, config.Timeout, ctx.Err))
	if err != nil {
		return nil, nil, err
	}
	info, err := fdStat(int(mailFile.Fd()))
	if err != nil || fingerprint(info) != row.fingerprint {
		return nil, nil, os.ErrNotExist
	}
	if config.AttachmentID == 0 {
		return result, nil, nil
	}
	if len(result.Attachments) != 1 || result.Attachments[0].ID != config.AttachmentID || !result.Attachments[0].Downloadable {
		return nil, nil, os.ErrNotExist
	}
	file, info, err := openFile(workspace, "attachment", nil)
	if err != nil {
		return nil, nil, err
	}
	if info.Size > maxAttachmentBytes {
		file.Close()
		return nil, nil, errors.New("attachment exceeds extraction limit")
	}
	return result, file, nil
}
