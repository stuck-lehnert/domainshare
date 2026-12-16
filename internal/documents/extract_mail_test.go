package documents

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attilabuti/crtf"
)

const mimeMailFixture = `From: =?ISO-8859-1?Q?J=F6rg?= <joerg@example.test>
To: Empfänger <recipient@example.test>
Subject: =?UTF-8?B?UHLDvGZ1bmc=?=
Date: Tue, 16 Dec 2025 13:15:00 +0100
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=outer

--outer
Content-Type: multipart/alternative; boundary=alternative

--alternative
Content-Type: text/html; charset=UTF-8

<p>Discarded alternative</p>
--alternative
Content-Type: text/plain; charset=ISO-8859-1
Content-Transfer-Encoding: quoted-printable

Stra=DFe: Testvorgang
--alternative--
--outer
Content-Type: text/plain; name=notes.txt
Content-Disposition: attachment; filename*=UTF-8''Notizen%20M%C3%A4rz.txt

attachment body should not appear
--outer--
`

func TestExtractMIMEMessageTypes(t *testing.T) {
	for _, extension := range []string{".eml", ".emlx"} {
		t.Run(extension, func(t *testing.T) {
			raw := mimeMailFixture
			if extension == ".emlx" {
				raw = fmt.Sprintf("%-10d\n%s<?xml version=\"1.0\"?><plist>Apple metadata</plist>", len(raw), raw)
			}
			path := filepath.Join(t.TempDir(), "message"+extension)
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			text, err := extractMail(path, extension)
			if err != nil {
				t.Fatal(err)
			}
			for _, expected := range []string{
				"Betreff: Prüfung", "Von: Jörg <joerg@example.test>", "An: Empfänger <recipient@example.test>",
				"Datum: 16.12.2025 13:15 +01:00", "Anhänge: Notizen März.txt", "\n\nStraße: Testvorgang",
			} {
				if !strings.Contains(text, expected) {
					t.Errorf("missing %q in %q", expected, text)
				}
			}
			for _, excluded := range []string{"Discarded alternative", "attachment body", "Apple metadata"} {
				if strings.Contains(text, excluded) {
					t.Errorf("unexpected %q in %q", excluded, text)
				}
			}
		})
	}
}

func TestMailHTMLExtractsTextWithoutResources(t *testing.T) {
	fixture := `Subject: Test
MIME-Version: 1.0
Content-Type: multipart/related; boundary=mime; start="<message>"

--mime
Content-Type: text/plain
Content-ID: <resource>

not a message body
--mime
Content-Type: text/html; charset=utf-8
Content-ID: <message>

<html><head><link href="https://tracker.test/css" rel="stylesheet"></head><body>
<p>Hallo <strong>Jörg</strong><br>hier ist die Nachricht.</p>
<table><tr><td>Erste Zelle</td><td>Zweite Zelle</td></tr></table>
<img src="https://tracker.test/img"><img src="cid:test"><iframe src="https://tracker.test/frame"></iframe>
<style>p {background-image:url(https://tracker.test/background)}</style><script>hidden()</script>
<a href="https://tracker.test/link">Linktext</a>
</body></html>
--mime--
`
	message, err := readMIMEMessage(strings.NewReader(fixture), mailReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const want = "Hallo Jörg\nhier ist die Nachricht.\nErste Zelle Zweite Zelle\nLinktext"
	if message.body != want {
		t.Fatalf("body = %q, want %q", message.body, want)
	}
}

func TestMailPreviewRendersOnlyEmbeddedImages(t *testing.T) {
	const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a36QAAAAASUVORK5CYII="
	mail := `Subject: Nachricht mit Logo
From: Alice <alice@example.test>
To: Bob <bob@example.test>
Content-Type: multipart/mixed; boundary=outer

--outer
Content-Type: multipart/alternative; boundary=alternative

--alternative
Content-Type: text/plain

Nur die Reintext-Variante
--alternative
Content-Type: multipart/related; boundary=related; start="<html@example.test>"

--related
Content-Type: image/png
Content-Location: photo.png
Content-Transfer-Encoding: base64

` + png + `
--related
Content-Type: text/html; charset=utf-8
Content-ID: <html@example.test>

<h2>Formatierter Betreff</h2><p>Hallo <strong>Bob</strong></p><p><span>&nbsp;</span></p><div><br></div>
<img src="cid:logo%40example.test" alt="Logo" srcset="https://tracker.test/srcset">
<img src="photo.png" alt="Foto">
<img src="data:image/png;base64,` + png + `" alt="Direkt eingebettet">
<img src="https://tracker.test/pixel">
<div style="background:url(https://tracker.test/css)" onclick="bad()">Text</div>
<style>body{background:red}</style><script>hidden-content</script>
<a href="javascript:bad()">Unsicherer Link</a><a href="https://example.test/faq">FAQ</a>
--related
Content-Type: image/png; name=logo.png
Content-Disposition: inline; filename=logo.png
Content-ID: <logo@example.test>
Content-Transfer-Encoding: base64

` + png + `
--related--
--alternative--
--outer
Content-Type: application/pdf
Content-Disposition: attachment; filename=report.pdf

%PDF-1.7
--outer--
`
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.eml")
	if err := os.WriteFile(path, []byte(mail), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	view, err := extractMailPreview(file, ".eml")
	if err != nil {
		t.Fatal(err)
	}
	if view.Subject != "Nachricht mit Logo" || view.From != "Alice <alice@example.test>" || view.To != "Bob <bob@example.test>" ||
		len(view.Images) != 3 || !view.BlockedImages || view.UnavailableImages || view.Text != "" {
		t.Fatalf("unexpected mail preview metadata: %+v", view)
	}
	if len(view.Attachments) != 1 || view.Attachments[0].ID != 2 || view.Attachments[0].Name != "report.pdf" {
		t.Fatalf("expected the real attachment at its original ordinal: %+v", view.Attachments)
	}
	data, err := json.Marshal(view.Body)
	if err != nil {
		t.Fatal(err)
	}
	markup := string(data)
	for _, needle := range []string{"Formatierter Betreff", `"tag":"strong"`, `"tag":"img","text":"Logo","image":1`, "https://example.test/faq"} {
		if !strings.Contains(markup, needle) {
			t.Errorf("missing %q in %s", needle, markup)
		}
	}
	for _, needle := range []string{"javascript:", "tracker.test", "onclick", "hidden-content", "Nur die Reintext"} {
		if strings.Contains(markup, needle) {
			t.Errorf("unexpected %q in %s", needle, markup)
		}
	}
	if strings.Contains(markup, `"tag":"br"`) || strings.Contains(markup, `"text":" "`) {
		t.Errorf("empty Outlook spacer survived: %s", markup)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	download, err := extractMailAttachments(file, ".eml", 2, filepath.Join(dir, "attachment"))
	if err != nil || len(download) != 1 || download[0].Name != "report.pdf" {
		t.Fatalf("download ordinal changed: %+v (%v)", download, err)
	}
}

func TestOutlookRTFAttachmentPositionsAndSpacing(t *testing.T) {
	raw := `{\rtf1\ansi\ansicpg1252{\fonttbl{\f0 Arial;}}Vor dem Bild\par\par\par\par\objattph\parNach dem Bild}`
	// Delimit the second control word as Outlook does.
	raw = strings.ReplaceAll(raw, `\parNach`, `\par Nach`)
	plain, markup := decodeOutlookRTF(crtf.Compress([]byte(raw), true))
	if markup != "" || !strings.Contains(plain, "Vor dem Bild\n\n\n\n\ufffc\nNach dem Bild") || strings.Contains(plain, "Arial") {
		t.Fatalf("unexpected RTF text %q, HTML %q", plain, markup)
	}
	image := &embeddedMailImage{data: []byte{1}, mediaType: "image/png", inline: true, name: "logo.png"}
	view := &mailViewReader{view: &MailView{}, placements: []mailImagePlacement{{position: 12, image: image}}}
	view.formatPlainBody(plain)
	if len(view.view.Body) != 3 || view.view.Body[0].Text != "Vor dem Bild\n\n" ||
		view.view.Body[1].Tag != "img" || view.view.Body[2].Text != "\nNach dem Bild" {
		t.Fatalf("image not at its RTF anchor: %+v", view.view.Body)
	}

	rawHTML := `{\rtf1\ansi\ansicpg1252\fromhtml1{\*\htmltag64 <p>Links<img src="cid:test">Rechts</p>}\htmlrtf1 Extra RTF text\htmlrtf0}`
	_, extracted := decodeOutlookRTF(crtf.Compress([]byte(rawHTML), true))
	if extracted != `<p>Links<img src="cid:test">Rechts</p>` {
		t.Fatalf("unexpected encapsulated HTML: %q", extracted)
	}

	out := &mailViewReader{view: &MailView{}, placements: []mailImagePlacement{{position: 3, image: image}}}
	out.formatPlainBody("😀aAfter")
	if len(out.view.Body) != 3 || out.view.Body[0].Text != "😀a" || out.view.Body[1].Tag != "img" ||
		out.view.Body[2].Text != "After" {
		t.Fatalf("UTF-16 rendering offset not preserved: %+v", out.view.Body)
	}
}

func TestMailThumbnailRendersJPEG(t *testing.T) {
	thumbnail, err := renderMailThumbnail(&MailView{Subject: "Projektabstimmung", From: "Test Sender", Text: "Erster Absatz.\n\nZweiter Absatz."})
	if err != nil {
		t.Fatal(err)
	}
	picture, err := jpeg.Decode(bytes.NewReader(thumbnail))
	if err != nil || picture.Bounds().Dx() != 520 || picture.Bounds().Dy() != 670 {
		t.Fatalf("invalid thumbnail image: %v", err)
	}
}

func TestDownloadMIMEAttachmentsKeepsIdenticalNamesSeparate(t *testing.T) {
	raw := `Subject: Attachments
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=outer

--outer
Content-Type: text/plain
Content-Disposition: attachment; filename="../../same.txt"
Content-Transfer-Encoding: quoted-printable

first=20file
--outer
Content-Type: text/plain
Content-Disposition: attachment; filename="same.txt"
Content-Transfer-Encoding: base64

c2Vjb25kIGZpbGU=
--outer
Content-Type: message/rfc822

Subject: Attached mail

Attached text
--outer--
`
	for _, extension := range []string{".eml", ".emlx"} {
		t.Run(extension, func(t *testing.T) {
			input := raw
			if extension == ".emlx" {
				input = fmt.Sprintf("%d\n%s<plist/>", len(raw), raw)
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "message"+extension)
			if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
				t.Fatal(err)
			}
			extract := func(id int) []MailAttachment {
				t.Helper()
				file, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				attachments, err := extractMailAttachments(file, extension, id, filepath.Join(dir, "attachment"))
				if err != nil {
					t.Fatal(err)
				}
				return attachments
			}
			list := extract(0)
			if len(list) != 3 || list[0].Name != "same.txt" || list[1].Name != list[0].Name ||
				list[1].ID != 2 || list[2].Name != "Anhang-3.eml" || !list[2].Downloadable {
				t.Fatalf("unexpected attachments: %+v", list)
			}
			for index, want := range []string{"first file", "second file", "Subject: Attached mail\n\nAttached text"} {
				if got := extract(index + 1); len(got) != 1 || got[0].ID != index+1 {
					t.Fatalf("could not select attachment: %+v", got)
				}
				output := filepath.Join(dir, "attachment")
				content, err := os.ReadFile(output)
				if err != nil || string(content) != want {
					t.Fatalf("got %q, want %q (%v)", content, want, err)
				}
				if err := os.Remove(output); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestMailCatalogMigrationAndFullTextSearch(t *testing.T) {
	fixture := makeDocumentFixture(t)
	fixture.openCatalog(t)
	ctx := t.Context()
	index := fixture.indexer()
	sources, _, err := index.refreshSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := sources["data:id-a"]
	const pdf = "old.pdf"
	const email = "message.eml"
	putDocumentFile(t, source.root, pdf, "pdf placeholder", 0o600)
	putDocumentFile(t, source.root, email, mimeMailFixture, 0o600)
	for _, name := range []string{pdf, email} {
		if err := discoverFile(ctx, fixture.Catalog, source, name, 1); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate the old view and FTS triggers. The .eml was already indexed by name.
	legacy := strings.ReplaceAll(contentSearchView+contentSearchTriggers, ","+mailTypes, "")
	if _, err := fixture.Catalog.Exec(dropContentSearch + legacy + `
		UPDATE documents SET state='ready',body='Ursprünglicher Inhalt',pages=3,preview='0123456789abcdef0123456789abcdef.jpg' WHERE extension='.pdf';
		UPDATE documents SET state='name-only',body='Altlast',attempts=4 WHERE extension='.eml';
		PRAGMA user_version=3;`); err != nil {
		t.Fatal(err)
	}
	if err := ensureCatalog(ctx, fixture.Catalog); err != nil {
		t.Fatal(err)
	}

	var emailRow, pdfRow catalogRow
	if err := fixture.Catalog.QueryRow(`SELECT `+documentColumns+` FROM documents d WHERE name=?`, email).Scan(emailRow.columns()...); err != nil {
		t.Fatal(err)
	}
	if err := fixture.Catalog.QueryRow(`SELECT `+documentColumns+` FROM documents d WHERE name=?`, pdf).Scan(pdfRow.columns()...); err != nil {
		t.Fatal(err)
	}
	if emailRow.State != "pending" || emailRow.Attempts != 0 {
		t.Fatalf("mail not queued: %+v", emailRow)
	}

	extracted, err := extractMail(filepath.Join(source.root, email), ".eml")
	if err != nil {
		t.Fatal(err)
	}
	if err := index.finishJob(ctx, fixture.Catalog, emailRow, source, &extractionResult{Body: extracted}); err != nil {
		t.Fatal(err)
	}
	for term, wantID := range map[string]string{
		"Ursprunglicher": pdfRow.ID, "Testvorgang": emailRow.ID, "Prufung": emailRow.ID, "Joerg": emailRow.ID,
	} {
		result, err := fixture.Search(ctx, fixture.identity, url.Values{"q": {term}, "scope": {"content"}})
		if err != nil || len(result.Items) != 1 || result.Items[0].ID != wantID {
			t.Errorf("search %q = %+v (%v)", term, result, err)
		}
	}
	noMatch, err := fixture.Search(ctx, fixture.identity, url.Values{"q": {"Altlast"}, "scope": {"content"}})
	if err != nil || len(noMatch.Items) != 0 {
		t.Errorf("old mail body survived migration: %+v (%v)", noMatch, err)
	}
	pdfDetail, err := fixture.Detail(ctx, fixture.identity, pdfRow.ID)
	if err != nil || pdfDetail.Text != "Ursprünglicher Inhalt" || !pdfDetail.HasPreview || pdfDetail.Pages != 3 {
		t.Fatalf("migration changed existing PDF: %+v (%v)", pdfDetail, err)
	}
	detail, err := fixture.Detail(ctx, fixture.identity, emailRow.ID)
	if err != nil || detail.Text != extracted || detail.State != "ready" {
		t.Fatalf("mail detail = %+v (%v)", detail, err)
	}
	if _, err := fixture.Catalog.Exec(`INSERT INTO document_fts(document_fts,rank) VALUES('integrity-check',1)`); err != nil {
		t.Fatal(err)
	}
}
