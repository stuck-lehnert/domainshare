package documents

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"strings"
	"sync"

	"github.com/stuck-lehnert/domainshare/internal/directory"
	"golang.org/x/image/draw"
	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
)

const mailThumbnailCacheSize = 128

var mailThumbnailSlots = make(chan struct{}, 2)
var mailThumbnailCache = struct {
	sync.Mutex
	images map[string][]byte
}{images: make(map[string][]byte)}

func (service Service) MailThumbnail(ctx context.Context, identity directory.Identity, id, version string) ([]byte, error) {
	row, source, mailFile, err := service.currentDocument(ctx, identity, id, false)
	if err != nil {
		return nil, err
	}
	defer mailFile.Close()
	if row.Extension != ".msg" || row.public(source).Version != version ||
		row.Size > int64(indexSetting("DOCUMENT_MAX_FILE_MB", 512, 1, 4096))<<20 {
		return nil, os.ErrNotExist
	}

	key := source.root + "\x00" + row.ID + version
	mailThumbnailCache.Lock()
	cached := mailThumbnailCache.images[key]
	mailThumbnailCache.Unlock()
	if cached != nil {
		return cached, nil
	}
	select {
	case mailThumbnailSlots <- struct{}{}:
		defer func() { <-mailThumbnailSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	result, _, err := runPinnedMailExtraction(ctx, row, mailFile, extractionConfig{Phase: "mail-thumbnail"})
	if err != nil {
		return nil, err
	}
	if len(result.Thumbnail) == 0 || len(result.Thumbnail) > 512<<10 {
		return nil, errors.New("invalid mail thumbnail")
	}
	mailThumbnailCache.Lock()
	if len(mailThumbnailCache.images) >= mailThumbnailCacheSize {
		for oldest := range mailThumbnailCache.images {
			delete(mailThumbnailCache.images, oldest)
			break
		}
	}
	mailThumbnailCache.images[key] = result.Thumbnail
	mailThumbnailCache.Unlock()
	return result.Thumbnail, nil
}

const thumbnailMargin = 27

type mailPageThumbnail struct {
	canvas *image.RGBA
	y      int
}

func renderMailThumbnail(view *MailView) ([]byte, error) {
	if view.Subject == "" && view.From == "" && view.Text == "" && len(view.Body) == 0 {
		return nil, errors.New("empty mail thumbnail")
	}
	canvas := image.NewRGBA(image.Rect(0, 0, 520, 670))
	draw.Draw(canvas, canvas.Bounds(), image.White, image.Point{}, draw.Src)
	page := mailPageThumbnail{canvas: canvas, y: thumbnailMargin}

	bold, err := mailThumbnailFont(gobold.TTF, 22)
	if err != nil {
		return nil, err
	}
	defer bold.Close()
	regular, err := mailThumbnailFont(goregular.TTF, 15)
	if err != nil {
		return nil, err
	}
	defer regular.Close()
	if view.Subject != "" {
		page.text(compactMailField(view.Subject, 140), bold, 26, 3)
		page.y += 8
	}
	for _, field := range []struct{ label, value string }{
		{"Von", view.From}, {"An", view.To}, {"Datum", view.Date},
	} {
		if field.value != "" {
			page.text(field.label+"  "+compactMailField(field.value, 95), regular, 20, 1)
		}
	}
	page.y += 8
	draw.Draw(canvas, image.Rect(thumbnailMargin, page.y, canvas.Bounds().Dx()-thumbnailMargin, page.y+1),
		image.NewUniform(color.Gray{Y: 190}), image.Point{}, draw.Src)
	page.y += 17

	var text strings.Builder
	text.WriteString(view.Text)
	flush := func() {
		page.text(compactMailBody(strings.TrimSpace(text.String())), regular, 20, 24)
		text.Reset()
	}
	var walk func([]MailNode)
	walk = func(nodes []MailNode) {
		for _, node := range nodes {
			if page.y >= canvas.Bounds().Dy()-thumbnailMargin || text.Len() > 8000 {
				break
			}
			switch node.Tag {
			case "text", "plain":
				text.WriteString(node.Text)
			case "img":
				flush()
				if node.Image > 0 && node.Image <= len(view.Images) {
					page.photo(view.Images[node.Image-1], node.Width)
				}
			case "br", "hr":
				text.WriteByte('\n')
			case "p", "div", "li", "tr", "blockquote", "h1", "h2", "h3", "h4", "h5", "h6":
				text.WriteByte('\n')
				walk(node.Children)
				text.WriteByte('\n')
			default:
				walk(node.Children)
			}
		}
	}
	walk(view.Body)
	flush()

	var output bytes.Buffer
	err = jpeg.Encode(&output, canvas, &jpeg.Options{Quality: 86})
	return output.Bytes(), err
}

func mailThumbnailFont(data []byte, size float64) (font.Face, error) {
	parsed, err := opentype.Parse(data)
	if err != nil {
		return nil, err
	}
	return opentype.NewFace(parsed, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingFull})
}

func (page *mailPageThumbnail) text(text string, face font.Face, lineHeight, maxLines int) {
	drawer := font.Drawer{Dst: page.canvas, Src: image.NewUniform(color.Gray{Y: 17}), Face: face}
	width := fixed.I(page.canvas.Bounds().Dx() - 2*thumbnailMargin)
	lineCount := 0
	drawLine := func(line string) bool {
		if lineCount >= maxLines || page.y+lineHeight > page.canvas.Bounds().Dy()-thumbnailMargin {
			return false
		}
		drawer.Dot = fixed.P(thumbnailMargin, page.y+face.Metrics().Ascent.Ceil())
		drawer.DrawString(line)
		page.y += lineHeight
		lineCount++
		return true
	}

	if text == "" {
		return
	}
	for _, paragraph := range strings.Split(text, "\n") {
		line := ""
		for _, word := range strings.Fields(paragraph) {
			word = limitRunes(word, 100)
			if line == "" {
				line = word
			} else if drawer.MeasureString(line+" "+word) <= width {
				line += " " + word
			} else {
				if !drawLine(line) {
					return
				}
				line = word
			}
		}
		if !drawLine(line) {
			return
		}
	}
}

func (page *mailPageThumbnail) photo(data string, preferredWidth int) {
	_, payload, ok := strings.Cut(data, ",")
	if !ok {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return
	}
	picture, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return
	}
	source := picture.Bounds()
	width := min(page.canvas.Bounds().Dx()-2*thumbnailMargin, source.Dx())
	if preferredWidth > 0 {
		width = min(width, preferredWidth)
	}
	height := max(1, width*source.Dy()/source.Dx())
	space := page.canvas.Bounds().Dy() - thumbnailMargin - page.y
	if space <= 0 {
		return
	}
	if height > space {
		width = max(1, width*space/height)
		height = space
	}
	target := image.Rect(thumbnailMargin, page.y, thumbnailMargin+width, page.y+height)
	draw.CatmullRom.Scale(page.canvas, target, picture, source, draw.Over, nil)
	page.y += height + 8
}
