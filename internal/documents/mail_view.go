package documents

import (
	"bytes"
	"encoding/base64"
	"image"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

const (
	maxInlineImageBytes  = 2 << 20
	maxInlineImagesBytes = 4 << 20
	maxMailViewTextBytes = 512 << 10
)

type MailView struct {
	Subject           string           `json:"subject"`
	From              string           `json:"from"`
	To                string           `json:"to"`
	Cc                string           `json:"cc"`
	Date              string           `json:"date"`
	Text              string           `json:"text,omitempty"`
	Body              []MailNode       `json:"body,omitempty"`
	Images            []string         `json:"images,omitempty"`
	Attachments       []MailAttachment `json:"attachments"`
	BlockedImages     bool             `json:"blockedImages,omitempty"`
	UnavailableImages bool             `json:"unavailableImages,omitempty"`
}

// MailNode carries formatting and typed content without sending email markup
// or resource attributes to the browser.
type MailNode struct {
	Tag      string     `json:"tag"`
	Text     string     `json:"text,omitempty"`
	Href     string     `json:"href,omitempty"`
	Image    int        `json:"image,omitempty"`
	Colspan  int        `json:"colspan,omitempty"`
	Rowspan  int        `json:"rowspan,omitempty"`
	Width    int        `json:"width,omitempty"`
	Children []MailNode `json:"children,omitempty"`
}

type embeddedMailImage struct {
	data                []byte
	name, mediaType     string
	attachmentID, index int
	inline              bool
}

type mailViewReader struct {
	view           *MailView
	refs           map[string]*embeddedMailImage
	embedded       []*embeddedMailImage
	placements     []mailImagePlacement
	remainingImage int
	remainingText  int
	remainingNodes int
}

type mailImagePlacement struct {
	position uint32
	image    *embeddedMailImage
}

var excessMailBlankLines = regexp.MustCompile(`\n(?:[\t \x{00a0}]*\n){2,}`)

func extractMailPreview(file *os.File, extension string) (*MailView, error) {
	out := &mailViewReader{
		view: &MailView{Attachments: []MailAttachment{}}, refs: make(map[string]*embeddedMailImage),
		remainingImage: maxInlineImagesBytes, remainingText: maxMailViewTextBytes, remainingNodes: 10_000,
	}
	count := 0
	message, err := readMail(file, extension, mailReadOptions{rich: true, attachment: func(part mailPart) {
		id := 0
		if part.listed {
			count++
			if count > maxMailAttachments {
				return
			}
			id = count
		}
		item, payload := inspectMailAttachment(part, id)
		if part.listed {
			out.view.Attachments = append(out.view.Attachments, item)
		}
		var placement *mailImagePlacement
		if part.renderPosition != nil {
			out.placements = append(out.placements, mailImagePlacement{position: *part.renderPosition})
			placement = &out.placements[len(out.placements)-1]
		}
		if payload == nil || !strings.HasPrefix(item.Preview, "image/") ||
			!(part.inline || part.contentID != "" || part.contentLocation != "" || placement != nil) {
			return
		}
		data, err := io.ReadAll(io.LimitReader(payload, int64(min(maxInlineImageBytes, out.remainingImage))+1))
		if err != nil {
			data = nil
		}
		image := &embeddedMailImage{name: item.Name, attachmentID: id, inline: part.inline || placement != nil}
		if mediaType := inlineImageType(data, out.remainingImage); mediaType != "" {
			image.data, image.mediaType = data, mediaType
			out.remainingImage -= len(data)
		}
		if id == 0 && part.name == "" {
			image.name = "Eingebettetes Bild"
		}
		out.embedded = append(out.embedded, image)
		if placement != nil {
			placement.image = image
		}
		if key := normalizeContentID(part.contentID); key != "" && out.refs["cid:"+key] == nil {
			out.refs["cid:"+key] = image
		}
		if key := strings.TrimSpace(part.contentLocation); key != "" && out.refs["location:"+key] == nil {
			out.refs["location:"+key] = image
		}
	}})
	if err != nil && message.subject == "" && message.from == "" && len(out.view.Attachments) == 0 {
		return nil, err
	}
	out.view.Subject = compactMailField(message.subject, 4096)
	out.view.From = compactMailField(message.from, 4096)
	out.view.To = compactMailField(message.to, 4096)
	out.view.Cc = compactMailField(message.cc, 4096)
	out.view.Date = compactMailField(message.date, 256)
	if message.html != "" {
		if root, err := html.Parse(strings.NewReader(message.html)); err == nil {
			out.view.Body = out.formatNodes(root, nil, 0)
		}
	}
	if len(out.view.Body) == 0 {
		body := message.body
		if strings.ContainsRune(message.rtfText, outlookObjectPlaceholder) || strings.TrimSpace(body) == "" {
			body = message.rtfText
		}
		out.formatPlainBody(body)
	}
	rendered := make(map[int]bool)
	for _, image := range out.embedded {
		if image.inline && image.index == 0 {
			out.view.UnavailableImages = true
		}
		if (image.index != 0 || image.inline) && image.attachmentID != 0 {
			rendered[image.attachmentID] = true
		}
	}
	visible := out.view.Attachments[:0]
	for _, attachment := range out.view.Attachments {
		if !rendered[attachment.ID] {
			visible = append(visible, attachment)
		}
	}
	out.view.Attachments = visible
	return out.view, nil
}

func compactMailBody(value string) string {
	value = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(value)
	return excessMailBlankLines.ReplaceAllString(value, "\n\n")
}

func (out *mailViewReader) formatPlainBody(body string) {
	body = boundedMailViewText(body, maxMailViewTextBytes)
	if len(out.placements) == 0 {
		out.view.Text = strings.TrimSpace(compactMailBody(strings.ReplaceAll(body, string(outlookObjectPlaceholder), "")))
		return
	}
	sort.SliceStable(out.placements, func(i, j int) bool { return out.placements[i].position < out.placements[j].position })
	appendText := func(text string) {
		if text != "" {
			out.view.Body = append(out.view.Body, MailNode{Tag: "plain", Text: compactMailBody(text)})
		}
	}
	appendImage := func(image *embeddedMailImage) {
		if image != nil && image.data != nil {
			out.view.Body = append(out.view.Body, out.imageNode(image, image.name))
		}
	}
	if strings.ContainsRune(body, outlookObjectPlaceholder) {
		for i, text := range strings.Split(body, string(outlookObjectPlaceholder)) {
			if i > 0 && i <= len(out.placements) {
				appendImage(out.placements[i-1].image)
			}
			appendText(text)
		}
		return
	}
	// PR_RENDERING_POSITION is an offset in the original UTF-16 body.
	// Split before collapsing blank lines so offsets still refer to that body.
	last, object := 0, 0
	var position uint32
	for index, char := range body {
		for object < len(out.placements) && out.placements[object].position <= position {
			if out.placements[object].position == position {
				appendText(body[last:index])
				appendImage(out.placements[object].image)
				last = index
			}
			object++
		}
		position++
		if char > 0xffff {
			position++
		}
	}
	appendText(body[last:])
	if object < len(out.placements) && out.placements[object].position == position {
		appendImage(out.placements[object].image)
	}
}

func compactMailField(value string, limit int) string {
	return limitRunes(strings.Join(strings.Fields(value), " "), limit)
}

func boundedMailViewText(text string, limit int) string {
	return strings.ToValidUTF8(text[:min(len(text), limit)], "")
}

func inlineImageType(data []byte, remaining int) string {
	if len(data) == 0 || len(data) > maxInlineImageBytes || len(data) > remaining {
		return ""
	}
	mediaType := mailAttachmentPreview(data)
	if !strings.HasPrefix(mediaType, "image/") {
		return ""
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width <= 0 || config.Height <= 0 || config.Width > maximumPixels/config.Height {
		return ""
	}
	return mediaType
}

func normalizeContentID(value string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(value), "<>"))
}

func (out *mailViewReader) imageNode(image *embeddedMailImage, alt string) MailNode {
	if image.index == 0 {
		out.view.Images = append(out.view.Images, "data:"+image.mediaType+";base64,"+base64.StdEncoding.EncodeToString(image.data))
		image.index = len(out.view.Images)
	}
	return MailNode{Tag: "img", Image: image.index, Text: compactMailField(alt, 300)}
}

func (out *mailViewReader) findImage(src string) *embeddedMailImage {
	if len(src) >= 4 && strings.EqualFold(src[:4], "cid:") {
		if decoded, err := url.PathUnescape(src[4:]); err == nil {
			return out.refs["cid:"+normalizeContentID(decoded)]
		}
		return nil
	}
	if image := out.refs["location:"+src]; image != nil {
		return image
	}
	if !strings.HasPrefix(src, "data:image/") {
		return nil
	}
	header, encoded, ok := strings.Cut(src, ",")
	if !ok || !strings.HasSuffix(header, ";base64") || len(encoded) > base64.StdEncoding.EncodedLen(maxInlineImageBytes) {
		return nil
	}
	if data, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		if mediaType := inlineImageType(data, out.remainingImage); mediaType != "" {
			out.remainingImage -= len(data)
			return &embeddedMailImage{data: data, mediaType: mediaType}
		}
	}
	return nil
}

func (out *mailViewReader) formatNodes(source *html.Node, nodes []MailNode, depth int) []MailNode {
	if depth > 64 || out.remainingNodes == 0 || out.remainingText == 0 {
		return nodes
	}
	out.remainingNodes--
	formatChildren := func(nodes []MailNode) []MailNode {
		for child := source.FirstChild; child != nil && out.remainingNodes > 0 && out.remainingText > 0; child = child.NextSibling {
			nodes = out.formatNodes(child, nodes, depth+1)
		}
		return nodes
	}
	if source.Type == html.TextNode {
		text := boundedMailViewText(source.Data, out.remainingText)
		out.remainingText -= min(len(source.Data), out.remainingText)
		return append(nodes, MailNode{Tag: "text", Text: text})
	}
	if source.Type != html.ElementNode {
		return formatChildren(nodes)
	}
	if source.Namespace != "" {
		return nodes
	}
	attrs := make(map[string]string, len(source.Attr))
	for _, attribute := range source.Attr {
		if attribute.Namespace == "" {
			attrs[attribute.Key] = attribute.Val
		}
	}
	if _, hidden := attrs["hidden"]; hidden {
		return nodes
	}
	node := MailNode{Tag: source.Data}
	switch source.Data {
	case "head", "script", "style", "noscript", "template", "iframe", "object", "embed", "button", "input":
		return nodes
	case "img", "v:imagedata":
		src := strings.TrimSpace(attrs["src"])
		if embedded := out.findImage(src); embedded != nil {
			if embedded.data != nil {
				node := out.imageNode(embedded, attrs["alt"])
				if width, err := strconv.Atoi(attrs["width"]); err == nil && width > 0 && width <= 1600 {
					node.Width = width
				}
				return append(nodes, node)
			}
			out.view.UnavailableImages = true
			return nodes
		}
		if src != "" {
			lower := strings.ToLower(src)
			if strings.HasPrefix(lower, "cid:") || strings.HasPrefix(lower, "data:") {
				out.view.UnavailableImages = true
			} else {
				out.view.BlockedImages = true
			}
		}
		return nodes
	case "a":
		href := strings.TrimSpace(attrs["href"])
		link, err := url.Parse(href)
		if err != nil || len(href) > 4096 || !(link.Scheme == "mailto" || (link.Scheme == "http" || link.Scheme == "https") && link.Host != "") {
			return formatChildren(nodes)
		}
		node.Href = href
	case "td", "th":
		node.Colspan = mailTableSpan(attrs["colspan"])
		node.Rowspan = mailTableSpan(attrs["rowspan"])
	case "p", "div", "span", "br", "hr", "strong", "b", "em", "i", "u", "s", "pre", "code", "blockquote",
		"ul", "ol", "li", "table", "thead", "tbody", "tfoot", "tr", "h1", "h2", "h3", "h4", "h5", "h6":
	default:
		return formatChildren(nodes)
	}
	node.Children = formatChildren(nil)
	if (node.Tag == "p" || node.Tag == "div") && !visibleMailContent(node.Children) {
		return nodes
	}
	return append(nodes, node)
}

func visibleMailContent(nodes []MailNode) bool {
	for _, node := range nodes {
		if strings.TrimSpace(node.Text) != "" || node.Tag == "img" || node.Tag == "hr" ||
			node.Tag == "table" || visibleMailContent(node.Children) {
			return true
		}
	}
	return false
}

func mailTableSpan(value string) int {
	if span, err := strconv.Atoi(value); err == nil && span >= 2 && span <= 20 {
		return span
	}
	return 0
}
