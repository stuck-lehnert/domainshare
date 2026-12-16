package documents

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/attilabuti/crtf"
)

const outlookObjectPlaceholder = '\ufffc'

func decodeOutlookRTF(data []byte) (plain, markup string) {
	if len(data) < 16 {
		return "", ""
	}
	size := binary.LittleEndian.Uint32(data[:4])
	rawSize := binary.LittleEndian.Uint32(data[4:8])
	// Validate the declared sizes before the decoder allocates its buffer.
	if size < 12 || uint64(size)+4 > uint64(len(data)) || rawSize > maxMailPart ||
		string(data[8:12]) == "MELA" && rawSize > size-12 {
		return "", ""
	}
	raw, err := crtf.Decompress(data)
	if err != nil || len(raw) > maxMailPart || !bytes.HasPrefix(raw, []byte(`{\rtf`)) {
		return "", ""
	}
	encapsulated := bytes.Contains(raw[:min(len(raw), 1024)], []byte(`\fromhtml1`))
	text := renderOutlookRTF(raw, encapsulated)
	if encapsulated {
		return "", text
	}
	return text, ""
}

type outlookRTFGroup struct {
	skip, starred, htmlRTF, hidden bool
	fallback                       int
}

// Read the visible text or the HTML encapsulated by Outlook. The resulting
// markup still goes through the mail view's tag and image allowlist.
func renderOutlookRTF(data []byte, html bool) string {
	group := outlookRTFGroup{fallback: 1}
	var stack []outlookRTFGroup
	var result strings.Builder
	var pending bytes.Buffer
	charset := "windows-1252"
	skipFallback := 0
	var highSurrogate rune
	flush := func() {
		if pending.Len() != 0 {
			result.WriteString(decodedMailText(pending.Bytes(), charset))
			pending.Reset()
		}
	}
	visible := func() bool { return !group.skip && !group.hidden && !(html && group.htmlRTF) }
	writeByte := func(value byte) {
		if skipFallback > 0 {
			skipFallback--
			return
		}
		if visible() {
			pending.WriteByte(value)
		}
	}
	writeRune := func(value rune) {
		flush()
		if highSurrogate != 0 {
			if utf16.IsSurrogate(value) && value >= 0xdc00 {
				result.WriteRune(utf16.DecodeRune(highSurrogate, value))
				highSurrogate = 0
				return
			}
			result.WriteRune('\ufffd')
			highSurrogate = 0
		}
		if value >= 0xd800 && value <= 0xdbff {
			highSurrogate = value
			return
		}
		result.WriteRune(value)
	}
	for i := 0; i < len(data); {
		value := data[i]
		i++
		switch value {
		case '{':
			if len(stack) >= 256 {
				return ""
			}
			stack = append(stack, group)
		case '}':
			if len(stack) == 0 {
				return ""
			}
			group, stack = stack[len(stack)-1], stack[:len(stack)-1]
		case '\r', '\n', 0:
		case '\\':
			if i == len(data) {
				break
			}
			if !rtfLetter(data[i]) {
				symbol := data[i]
				i++
				switch symbol {
				case '*':
					group.starred = true
				case '\'':
					if i+2 <= len(data) {
						if decoded, err := strconv.ParseUint(string(data[i:i+2]), 16, 8); err == nil {
							writeByte(byte(decoded))
						}
						i += 2
					}
				case '\\', '{', '}':
					writeByte(symbol)
				case '~':
					writeByte(' ')
				case '_':
					writeByte('-')
				}
				continue
			}
			start := i
			for i < len(data) && rtfLetter(data[i]) {
				i++
			}
			word := string(data[start:i])
			start = i
			if i < len(data) && data[i] == '-' {
				i++
			}
			for i < len(data) && data[i] >= '0' && data[i] <= '9' {
				i++
			}
			arg, argErr := strconv.Atoi(string(data[start:i]))
			if i < len(data) && data[i] == ' ' {
				i++
			}
			if group.starred {
				group.skip = group.skip || !(html && word == "htmltag") && word != "fldrslt"
				group.starred = false
				if html && word == "htmltag" {
					group.htmlRTF = false
				}
			}
			switch word {
			case "bin":
				if argErr != nil || arg < 0 || arg > len(data)-i {
					return ""
				}
				i += arg
			case "fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "listtable", "listoverridetable", "fldinst":
				group.skip = true
			case "ansicpg":
				if argErr == nil && !group.skip {
					flush()
					charset = outlookCodepage(uint64(arg), charset)
				}
			case "uc":
				if argErr == nil && arg >= 0 && arg <= 16 {
					group.fallback = arg
				}
			case "u":
				if argErr == nil {
					if visible() {
						writeRune(rune(uint16(arg)))
					}
					skipFallback = group.fallback
				}
			case "v":
				group.hidden = argErr != nil || arg != 0
			case "htmlrtf":
				group.htmlRTF = argErr != nil || arg != 0
			case "par", "line":
				if visible() {
					writeRune('\n')
				}
			case "tab":
				if visible() {
					writeRune('\t')
				}
			case "objattph":
				if visible() && !html {
					writeRune(outlookObjectPlaceholder)
				}
			}
		default:
			writeByte(value)
		}
	}
	if highSurrogate != 0 {
		flush()
		result.WriteRune('\ufffd')
	}
	flush()
	return result.String()
}

func rtfLetter(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}
