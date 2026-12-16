package webapi

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"time"

	"github.com/stuck-lehnert/domainshare/internal/documents"
)

const officeThumbnailLimit = 25 << 20
const officeThumbnailBytes = 512 << 10
const officeThumbnailCacheSize = 128

func (office *EuroOffice) thumbnail(w http.ResponseWriter, r *http.Request, id string) {
	session, ok := office.Auth.requireSession(w, r, true)
	if !ok {
		return
	}
	file, err := office.Files.OpenOffice(r.Context(), session.Identity, id)
	if err != nil {
		documentError(w, err)
		return
	}
	defer file.File.Close()
	if file.Size <= 0 || file.Size > officeThumbnailLimit || !officeViewableFormat(file.Extension) {
		http.NotFound(w, r)
		return
	}
	key := id + file.Version
	office.mu.Lock()
	image := office.thumbs[key]
	office.mu.Unlock()
	if image == nil {
		select {
		case office.converts <- struct{}{}:
			defer func() { <-office.converts }()
		case <-r.Context().Done():
			return
		}
		office.mu.Lock()
		image = office.thumbs[key]
		office.mu.Unlock()
		if image == nil {
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			image, err = office.convertThumbnail(ctx, file)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			office.mu.Lock()
			if len(office.thumbs) >= officeThumbnailCacheSize {
				for oldest := range office.thumbs {
					delete(office.thumbs, oldest)
					break
				}
			}
			office.thumbs[key] = image
			office.mu.Unlock()
		}
	}
	writeFile(w, r, bytes.NewReader(image), int64(len(image)), "image/png", "", "", false)
}

func (office *EuroOffice) convertThumbnail(ctx context.Context, file documents.OfficeFile) ([]byte, error) {
	var framing bytes.Buffer
	form := multipart.NewWriter(&framing)
	if err := form.WriteField("FullSheetPreview", "false"); err != nil {
		return nil, err
	}
	if _, err := form.CreateFormFile("data", file.Name); err != nil {
		return nil, err
	}
	start := framing.Len()
	if err := form.Close(); err != nil {
		return nil, err
	}
	framed := framing.Bytes()
	body := io.MultiReader(bytes.NewReader(framed[:start]), io.NewSectionReader(file.File, 0, file.Size), bytes.NewReader(framed[start:]))
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, office.internal.String()+"/cool/convert-to/png", body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", form.FormDataContentType())
	request.ContentLength = file.Size + int64(len(framed))
	response, err := office.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("Euro-Office thumbnail conversion failed")
	}
	image, err := io.ReadAll(io.LimitReader(response.Body, officeThumbnailBytes+1))
	if err != nil {
		return nil, err
	}
	config, err := png.DecodeConfig(bytes.NewReader(image))
	if err != nil || len(image) > officeThumbnailBytes || config.Width > 2500 || config.Height > 2500 {
		return nil, errors.New("invalid Euro-Office thumbnail")
	}
	return image, nil
}
