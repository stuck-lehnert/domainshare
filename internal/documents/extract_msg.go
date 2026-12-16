package documents

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/richardlehane/mscfb"
	"golang.org/x/text/encoding/unicode"
)

type outlookStreams map[string]*mscfb.File

func readOutlookMessage(input io.ReaderAt, options mailReadOptions) (mailMessage, error) {
	file, err := mscfb.New(input)
	if err != nil {
		return mailMessage{}, errors.New("invalid Outlook message container")
	}
	root := outlookStreams{}
	attachments := map[string]outlookStreams{}
	for _, entry := range file.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		switch {
		case len(entry.Path) == 0:
			root[entry.Name] = entry
		case len(entry.Path) == 1 && strings.HasPrefix(entry.Path[0], "__attach_version1.0_#"):
			storage := entry.Path[0]
			if attachments[storage] == nil {
				attachments[storage] = outlookStreams{}
			}
			attachments[storage][entry.Name] = entry
		}
	}

	properties, err := readOutlookStream(root["__properties_version1.0"], maxMailHeader)
	if err != nil || len(properties) < 32 {
		return mailMessage{}, errors.New("invalid Outlook message properties")
	}
	codepage := outlookCodepage(outlookProperty(properties, 0x3ffd0003), "windows-1252")
	internetCodepage := outlookCodepage(outlookProperty(properties, 0x3fde0003), codepage)

	result := mailMessage{options: options}
	for _, key := range sortedKeys(attachments) {
		streams := attachments[key]
		var name string
		for _, property := range []string{"3707", "3704", "3001"} {
			name = streams.text(property, codepage, maxMailHeader)
			if name != "" {
				break
			}
		}
		var payload io.Reader
		if stream := streams["__substg1.0_37010102"]; stream != nil {
			payload = stream
		}
		part := mailPart{name: name, listed: true, payload: payload,
			mediaType: streams.text("370E", codepage, maxMailHeader)}
		if options.rich {
			part.contentID = streams.text("3712", codepage, maxMailHeader)
			part.contentLocation = streams.text("3713", codepage, maxMailHeader)
			// PidTagAttachFlags follows the eight-byte attachment property header.
			if properties, err := readOutlookStream(streams["__properties_version1.0"], maxMailHeader); err == nil && len(properties) >= 8 {
				flags, _ := outlookPropertyValue(properties[8:], 0x37140003)
				part.inline = flags&0x04 != 0
				if value, ok := outlookPropertyValue(properties[8:], 0x370b0003); ok && uint32(value) != 0xffffffff {
					position := uint32(value)
					part.renderPosition = &position
				}
			}
		}
		result.addAttachment(part)
	}
	if options.attachment != nil && !options.rich {
		return result, nil
	}
	if headers := root.text("007D", codepage, maxMailHeader); headers != "" {
		reader := textproto.NewReader(bufio.NewReader(strings.NewReader(strings.TrimRight(headers, "\r\n") + "\r\n\r\n")))
		if header, err := reader.ReadMIMEHeader(); err == nil {
			result.readHeaders(mail.Header(header))
		}
	}
	msgSubject := root.text("0037", codepage, maxMailHeader)
	if msgSubject != "" {
		result.subject = msgSubject
	}
	if result.from == "" {
		name := root.text("0C1A", codepage, maxMailHeader)
		address := root.text("5D01", codepage, maxMailHeader)
		if address == "" {
			address = root.text("0C1F", codepage, maxMailHeader)
		}
		switch {
		case name == "" || name == address:
			result.from = address
		case address == "" || strings.HasPrefix(address, "/"):
			result.from = name
		default:
			result.from = name + " <" + address + ">"
		}
	}
	if result.to == "" {
		result.to = root.text("0E04", codepage, maxMailHeader)
	}
	if result.cc == "" {
		result.cc = root.text("0E03", codepage, maxMailHeader)
	}
	if result.date == "" {
		sent := outlookProperty(properties, 0x00390040)
		if sent == 0 {
			sent = outlookProperty(properties, 0x0e060040)
		}
		if sent != 0 {
			const windowsUnixOffset = 11_644_473_600
			result.date = mailDate(time.Unix(int64(sent/10_000_000)-windowsUnixOffset, 0).UTC())
		}
	}

	result.body = root.text("1000", internetCodepage, maxMailPart)
	if options.rich || strings.TrimSpace(result.body) == "" {
		markup := root.text("1013", internetCodepage, maxMailPart)
		if markup == "" {
			if data, _ := readOutlookStream(root["__substg1.0_10130102"], maxMailPart); len(data) > 0 {
				markup = decodeMailHTML(data, outlookCodepage(outlookProperty(properties, 0x3fde0003), ""))
			}
		}
		if options.rich {
			result.html = markup
			if result.html == "" {
				if data, err := readOutlookStream(root["__substg1.0_10090102"], maxMailPart); err == nil {
					result.rtfText, result.html = decodeOutlookRTF(data)
				}
			}
		} else if markup != "" {
			result.body = mailHTMLText([]byte(markup), "utf-8")
		}
	}

	return result, nil
}

func (streams outlookStreams) text(property, codepage string, limit int64) string {
	name := "__substg1.0_" + property
	if data, err := readOutlookStream(streams[name+"001F"], limit); err == nil && len(data) > 0 {
		decoded, _ := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(data[:len(data)&^1])
		return strings.TrimRight(string(decoded), "\x00")
	}
	if data, err := readOutlookStream(streams[name+"001E"], limit); err == nil {
		return strings.TrimRight(decodedMailText(data, codepage), "\x00")
	}
	return ""
}

func readOutlookStream(stream *mscfb.File, limit int64) ([]byte, error) {
	if stream == nil || stream.Size <= 0 {
		return nil, nil
	}
	if _, err := stream.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(stream, limit))
}

func outlookProperty(data []byte, tag uint32) uint64 {
	// Top-level Message property entries follow a 32-byte header.
	value, _ := outlookPropertyValue(data[32:], tag)
	return value
}

func outlookPropertyValue(data []byte, tag uint32) (uint64, bool) {
	for ; len(data) >= 16; data = data[16:] {
		if binary.LittleEndian.Uint32(data) == tag {
			return binary.LittleEndian.Uint64(data[8:16]), true
		}
	}
	return 0, false
}

func outlookCodepage(value uint64, fallback string) string {
	switch codepage := uint32(value); codepage {
	case 0:
		return fallback
	case 65001:
		return "utf-8"
	case 1200:
		return "utf-16le"
	case 1201:
		return "utf-16be"
	case 932:
		return "shift_jis"
	case 936:
		return "gbk"
	case 949:
		return "euc-kr"
	case 950:
		return "big5"
	case 20866:
		return "koi8-r"
	case 21866:
		return "koi8-u"
	default:
		if codepage >= 28591 && codepage <= 28606 {
			return "iso-8859-" + strconv.FormatUint(uint64(codepage-28590), 10)
		}
		return "windows-" + strconv.FormatUint(uint64(codepage), 10)
	}
}
