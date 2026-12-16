package documents

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
)

const (
	maxMailHeader = 256 << 10
	maxMailPart   = 2 * maxText
	maxMailParts  = 1000
)

type mailMessage struct {
	subject, from, to, cc, date, body, html, rtfText string
	attachments                                      []string
	options                                          mailReadOptions
}

type mailReadOptions struct {
	attachment func(mailPart)
	rich       bool
}

type mailPart struct {
	name, mediaType, contentID, contentLocation string
	listed, inline                              bool
	payload                                     io.Reader
	renderPosition                              *uint32
}

func extractMail(path, extension string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	message, err := readMail(file, extension, mailReadOptions{})
	if err != nil {
		return "", err
	}
	return message.text(), nil
}

func readMail(file *os.File, extension string, options mailReadOptions) (mailMessage, error) {
	if extension == ".msg" {
		return readOutlookMessage(file, options)
	}
	var input io.Reader = file
	if extension == ".emlx" {
		reader := bufio.NewReader(file)
		count, readErr := reader.ReadSlice('\n')
		length, lengthErr := strconv.ParseInt(strings.TrimSpace(string(count)), 10, 64)
		if readErr != nil || lengthErr != nil || length <= 0 {
			return mailMessage{}, errors.New("invalid Apple Mail message length")
		}
		input = io.LimitReader(reader, length)
	}
	return readMIMEMessage(input, options)
}

func (m mailMessage) text() string {
	var result strings.Builder
	fields := []struct{ label, value string }{
		{"Betreff", m.subject}, {"Von", m.from}, {"An", m.to}, {"Cc", m.cc}, {"Datum", m.date},
		{"Anhänge", strings.Join(m.attachments, ", ")},
	}
	for _, field := range fields {
		value := strings.Join(strings.Fields(field.value), " ")
		if value != "" {
			result.WriteString(field.label + ": " + limitRunes(value, 4096) + "\n")
		}
	}
	body := strings.TrimSpace(strings.NewReplacer("\r\n", "\n", "\r", "\n", "\x00", "").Replace(m.body))
	// The first blank line separates the header from the body in the preview.
	text := strings.TrimSuffix(result.String(), "\n") + "\n\n" + body
	text = text[:min(len(text), maxText)]
	return strings.ToValidUTF8(text, "")
}

func (m *mailMessage) addAttachment(part mailPart) {
	if m.options.attachment != nil {
		m.options.attachment(part)
		return
	}
	name := strings.TrimSpace(part.name)
	if name != "" && len(m.attachments) < 100 && !slices.Contains(m.attachments, name) {
		m.attachments = append(m.attachments, limitRunes(name, 255))
	}
}

func mailDate(t time.Time) string { return t.Format("02.01.2006 15:04 -07:00") }

func decodeMailHeader(value string) string {
	decoder := mime.WordDecoder{CharsetReader: func(label string, input io.Reader) (io.Reader, error) {
		encoding, err := htmlindex.Get(label)
		if err != nil {
			return nil, err
		}
		return encoding.NewDecoder().Reader(input), nil
	}}
	if decoded, err := decoder.DecodeHeader(value); err == nil {
		return decoded
	}
	return value
}

func (m *mailMessage) readHeaders(header mail.Header) {
	m.subject = decodeMailHeader(header.Get("Subject"))
	m.from = decodeMailHeader(header.Get("From"))
	m.to = decodeMailHeader(header.Get("To"))
	m.cc = decodeMailHeader(header.Get("Cc"))
	m.date = header.Get("Date")
	if date, err := header.Date(); err == nil {
		m.date = mailDate(date)
	}
}

func readMIMEMessage(input io.Reader, options mailReadOptions) (mailMessage, error) {
	// Bound the header independently of an arbitrarily large attachment.
	reader := bufio.NewReader(input)
	var header bytes.Buffer
	continued := false
	for {
		line, err := reader.ReadSlice('\n')
		if header.Len()+len(line) > maxMailHeader {
			return mailMessage{}, errors.New("email header is too large")
		}
		header.Write(line)
		if err == io.EOF || !continued && (bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n"))) {
			break
		}
		if err != nil && err != bufio.ErrBufferFull {
			return mailMessage{}, err
		}
		continued = err == bufio.ErrBufferFull
	}
	message, err := mail.ReadMessage(&header)
	if err != nil || len(message.Header) == 0 {
		return mailMessage{}, errors.New("invalid email header")
	}

	result := mailMessage{options: options}
	result.readHeaders(message.Header)
	parts := 0
	body, err := result.readMIMEPart(textproto.MIMEHeader(message.Header), reader, 0, &parts, true)
	result.body, result.html = body.text, body.html
	return result, err
}

type mailBody struct {
	text, html string
	plain      bool
}

func (b mailBody) empty() bool { return strings.TrimSpace(b.text) == "" && b.html == "" }

func (m *mailMessage) readMIMEPart(header textproto.MIMEHeader, input io.Reader, depth int, parts *int, bodyAllowed bool) (mailBody, error) {
	(*parts)++
	if depth > 20 || *parts > maxMailParts {
		return mailBody{}, errors.New("email has too many MIME parts")
	}
	contentType := header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(contentType)
	if contentType == "" {
		mediaType = "text/plain"
	} else if err != nil && mediaType == "" {
		return mailBody{}, errors.New("invalid email content type")
	}
	disposition, attributes, _ := mime.ParseMediaType(header.Get("Content-Disposition"))
	filename := attributes["filename"]
	if filename == "" {
		filename = params["name"]
	}
	switch strings.ToLower(strings.TrimSpace(header.Get("Content-Transfer-Encoding"))) {
	case "base64":
		input = base64.NewDecoder(base64.StdEncoding, input)
	case "quoted-printable":
		input = quotedprintable.NewReader(input)
	}

	part := mailPart{
		name: decodeMailHeader(filename), mediaType: mediaType, payload: input,
		contentID: header.Get("Content-ID"), contentLocation: header.Get("Content-Location"),
		inline: disposition == "inline" || !bodyAllowed && disposition != "attachment",
		listed: disposition == "attachment" || filename != "" || mediaType == "message/rfc822" || mediaType == "message/global" || mediaType == "message/external-body",
	}
	if mediaType == "message/external-body" {
		part.payload = nil
	}
	relatedImage := m.options.rich && (part.inline || part.contentID != "" || part.contentLocation != "") &&
		(strings.HasPrefix(mediaType, "image/") || mediaType == "application/octet-stream")
	if part.listed || relatedImage {
		m.addAttachment(part)
		return mailBody{}, nil
	}
	if !bodyAllowed {
		return mailBody{}, nil
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		return m.readMIMEParts(multipart.NewReader(input, params["boundary"]), mediaType, params["start"], depth, parts)
	}
	if mediaType != "text/plain" && mediaType != "text/html" {
		return mailBody{}, nil
	}
	if m.options.attachment != nil && !m.options.rich {
		return mailBody{}, nil
	}

	data, err := io.ReadAll(io.LimitReader(input, maxMailPart))
	if err != nil && len(data) == 0 {
		return mailBody{}, errors.New("invalid email body encoding")
	}
	if mediaType == "text/html" {
		if m.options.rich {
			return mailBody{html: decodeMailHTML(data, params["charset"])}, nil
		}
		return mailBody{text: mailHTMLText(data, params["charset"])}, nil
	}
	return mailBody{text: decodedMailText(data, params["charset"]), plain: true}, nil
}

func (m *mailMessage) readMIMEParts(reader *multipart.Reader, mediaType, start string, depth int, parts *int) (mailBody, error) {
	var body mailBody
	var partError error
	for position := 0; *parts < maxMailParts; position++ {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			partError = errors.New("invalid multipart email")
			break
		}
		isRelatedResource := mediaType == "multipart/related" &&
			(start == "" && position != 0 || start != "" && part.Header.Get("Content-ID") != start)
		candidate, err := m.readMIMEPart(part.Header, part, depth+1, parts, !isRelatedResource)
		if err != nil {
			partError = err
		}
		if m.options.rich && mediaType == "multipart/alternative" {
			if body.text == "" {
				body.text = candidate.text
			}
			if body.html == "" {
				body.html = candidate.html
			}
			continue
		}
		if !candidate.empty() && (body.empty() || mediaType == "multipart/alternative" &&
			candidate.plain && !body.plain) {
			body = candidate
		}
	}
	if !body.empty() {
		return body, nil
	}
	return body, partError
}

func decodedMailText(data []byte, label string) string {
	if label != "" {
		if encoding, err := htmlindex.Get(label); err == nil {
			if result, err := encoding.NewDecoder().Bytes(data); err == nil {
				return string(bytes.TrimPrefix(result, []byte{0xef, 0xbb, 0xbf}))
			}
		}
	}
	if utf8.Valid(data) {
		return string(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	}
	result, _ := charmap.Windows1252.NewDecoder().Bytes(data)
	return string(result)
}

func decodeMailHTML(data []byte, label string) string {
	encoding, err := htmlindex.Get(label)
	if err != nil {
		encoding, _, _ = charset.DetermineEncoding(data, "")
	}
	decoded, _ := encoding.NewDecoder().Bytes(data)
	return strings.ToValidUTF8(string(decoded), "\ufffd")
}

func mailHTMLText(data []byte, label string) string {
	root, err := html.Parse(strings.NewReader(decodeMailHTML(data, label)))
	if err != nil {
		return ""
	}
	var text strings.Builder
	var space bool
	line := func() {
		if text.Len() > 0 && text.String()[text.Len()-1] != '\n' {
			text.WriteByte('\n')
		}
		space = false
	}
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if text.Len() >= maxText {
			return
		}
		if node.Type == html.TextNode {
			for _, char := range node.Data {
				if unicode.IsSpace(char) {
					space = text.Len() > 0 && text.String()[text.Len()-1] != '\n'
				} else {
					if space {
						text.WriteByte(' ')
						space = false
					}
					text.WriteRune(char)
				}
				if text.Len() >= maxText {
					break
				}
			}
			return
		}
		if node.Type == html.ElementNode {
			switch node.Data {
			case "head", "script", "style", "noscript", "template", "svg", "math", "iframe", "object", "embed":
				return
			case "article", "blockquote", "br", "div", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "li", "p", "pre", "section", "tr":
				line()
				defer line()
			case "td", "th":
				space = text.Len() > 0 && text.String()[text.Len()-1] != '\n'
			}
		}
		for child := node.FirstChild; child != nil && text.Len() < maxText; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	return strings.TrimSpace(text.String())
}
