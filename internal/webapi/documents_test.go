package webapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuck-lehnert/domainshare/internal/directory"
	"github.com/stuck-lehnert/domainshare/internal/documents"
	"github.com/stuck-lehnert/domainshare/internal/webauth"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "document-extract" {
		os.Exit(documents.RunExtractHelper(os.Args[2]))
	}
	os.Exit(m.Run())
}

func TestMailAttachmentDownloadsCheckCurrentPermissions(t *testing.T) {
	if _, err := user.Lookup("document-ocr"); err != nil || os.Geteuid() != 0 {
		t.Skip("requires the production extractor account and root")
	}
	const host = "https://files.example.test"
	office, err := NewEuroOffice(host+OfficeProxyPath, "http://euro-office", host, host)
	if err != nil {
		t.Fatal(err)
	}
	mail := `Subject: Attachments
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=example

--example
Content-Type: text/html; charset=utf-8

<p>Message</p><img src="cid:test"><img src="https://tracker.example.test/pixel">
--example
Content-Type: application/pdf
Content-Disposition: attachment; filename*=UTF-8''R%C3%A9sum%C3%A9.pdf
Content-Transfer-Encoding: base64

JVBERi0xLjcKJSBiYXNlNjQgYXR0YWNobWVudA==
--example
Content-Type: image/svg+xml
Content-Disposition: attachment; filename="illustration.svg"

<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>
--example
Content-Type: image/png
Content-Disposition: inline; filename="logo.png"
Content-ID: <test>
Content-Transfer-Encoding: base64

iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a36QAAAAASUVORK5CYII=
--example--
`
	makeOfficeFixture(t, office, []byte(mail))
	if _, err := office.Files.Catalog.Exec(`UPDATE documents SET extension='.eml' WHERE id=?`, officeFixtureID); err != nil {
		t.Fatal(err)
	}
	identity := directory.Identity{SID: officeFixtureSID + "1101", Username: "Alice", Role: "user"}
	session, _, err := office.Auth.Sessions.Issue(t.Context(), identity)
	if err != nil {
		t.Fatal(err)
	}
	original, document, err := office.Files.Download(t.Context(), identity, officeFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	original.Close()
	api := DocumentAPI{Sessions: office.Auth, Files: office.Files}
	get := func(suffix, query string, status int, signedIn bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, host+"/api/documents/"+officeFixtureID+suffix+"?"+query, nil)
		if signedIn {
			r.AddCookie(&http.Cookie{Name: webauth.CookieName, Value: session})
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("attachment endpoint %s: %d, want %d (%s)", suffix, w.Code, status, w.Body)
		}
		return w
	}
	query := "v=" + document.Version
	get("/attachments", query, http.StatusUnauthorized, false)
	get("/mail", query, http.StatusUnauthorized, false)
	get("/attachments/1", "v=previous-version", http.StatusNotFound, true)
	list := get("/attachments", query, http.StatusOK, true)
	var attachments []documents.MailAttachment
	if err := json.Unmarshal(list.Body.Bytes(), &attachments); err != nil || len(attachments) != 3 ||
		attachments[0].Name != "Résumé.pdf" || attachments[0].Preview != "application/pdf" ||
		attachments[1].Name != "illustration.svg" || attachments[1].Preview != "" {
		t.Fatalf("unexpected attachments: %+v (%v)", attachments, err)
	}
	message := get("/mail", query, http.StatusOK, true)
	var preview documents.MailView
	if err := json.Unmarshal(message.Body.Bytes(), &preview); err != nil || len(preview.Images) != 1 ||
		len(preview.Attachments) != 2 || !preview.BlockedImages || strings.Contains(message.Body.String(), "tracker.example.test") {
		t.Fatalf("unexpected rich mail result: images=%d attachments=%d blocked=%t error=%v",
			len(preview.Images), len(preview.Attachments), preview.BlockedImages, err)
	}
	const expected = "%PDF-1.7\n% base64 attachment"
	download := get("/attachments/1", query, http.StatusOK, true)
	if download.Body.String() != expected || download.Header().Get("Content-Type") != "application/octet-stream" ||
		!strings.HasPrefix(download.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatal("download did not return the original PDF bytes as an attachment")
	}
	view := get("/attachments/1", query+"&preview=1", http.StatusOK, true)
	if view.Body.String() != expected || view.Header().Get("Content-Type") != "application/pdf" ||
		!strings.Contains(view.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatal("PDF preview did not use the safe inline response")
	}
	get("/attachments/2", query+"&preview=1", http.StatusUnsupportedMediaType, true)
	get("/attachments/4", query, http.StatusNotFound, true)
	if _, err := office.Files.Policy.Exec(`DELETE FROM folder_permissions WHERE principalId=?`, identity.SID); err != nil {
		t.Fatal(err)
	}
	get("/attachments", query, http.StatusNotFound, true)
	get("/attachments/1", query, http.StatusNotFound, true)
	get("/mail", query, http.StatusNotFound, true)
}

func TestSearchResultPDFBytes(t *testing.T) {
	agent, ad, revokeShare := setupAgent(t)
	ctx := t.Context()
	root := filepath.Join(agent.Files.DataRoot, "Reports")
	catalog, err := documents.OpenCatalog(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	agent.Files.Catalog = catalog
	if _, err := catalog.ExecContext(ctx, `INSERT INTO document_sources(id,kind,label,root) VALUES('data:reports','data','Reports',?)`, root); err != nil {
		t.Fatal(err)
	}

	const pdfID = "00112233445566778899aabbccddeeff"
	const textID = "ffeeddccbbaa99887766554433221100"
	const pdf = "%PDF-1.7\n% original file bytes\n"
	for _, file := range []struct{ id, name, extension, content string }{
		{pdfID, "Report.pdf", ".pdf", pdf},
		{textID, "Notes.txt", ".txt", "Plain text file"},
	} {
		path := filepath.Join(root, file.name)
		if err := os.WriteFile(path, []byte(file.content), 0o600); err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			t.Fatal(err)
		}
		fingerprint := fmt.Sprintf("%d:%d:%d:%d:%d", st.Dev, st.Ino, st.Size, st.Mtim.Nano(), st.Ctim.Nano())
		if _, err := catalog.ExecContext(ctx, `INSERT INTO documents(id,source_id,path,name,extension,size,modified,fingerprint)
			VALUES(?,'data:reports',?,?,?,?,?,?)`, file.id, file.name, file.name, file.extension, st.Size, st.Mtim.Sec, fingerprint); err != nil {
			t.Fatal(err)
		}
	}

	sessions, err := webauth.New(ctx, agent.Files.Policy, "synthetic-test-session-key-not-used-in-production", time.Hour, time.Minute, ad.CurrentIdentity)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := ad.CurrentIdentity(ctx, userSID)
	if err != nil {
		t.Fatal(err)
	}
	browserToken, _, err := sessions.Issue(ctx, identity)
	if err != nil {
		t.Fatal(err)
	}
	agentToken, err := agent.Tokens.Issue(ctx, "PDF fixture", map[string]string{userSID: "alice"}, 1, "admin")
	if err != nil {
		t.Fatal(err)
	}

	api := DocumentAPI{Files: agent.Files, Sessions: SessionAPI{Sessions: sessions}}
	agent.Indexed = api.ServeIdentity

	request := func(asAgent bool, path, byteRange string) *httptest.ResponseRecorder {
		t.Helper()
		handler := http.Handler(api)
		prefix := "/api"
		if asAgent {
			handler, prefix = agent, agentPrefix
			separator := "?"
			if strings.Contains(path, "?") {
				separator = "&"
			}
			path += separator + "username=alice"
		}
		req := httptest.NewRequest("GET", "https://files.example.test"+prefix+path, nil)
		if asAgent {
			req.Header.Set("Authorization", "Bearer "+agentToken.Raw)
		} else {
			req.AddCookie(&http.Cookie{Name: webauth.CookieName, Value: browserToken})
		}
		if byteRange != "" {
			req.Header.Set("Range", byteRange)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	for _, asAgent := range []bool{false, true} {
		name, searchPath := "browser", "/documents"
		if asAgent {
			name, searchPath = "agent", "/search"
		}
		t.Run(name, func(t *testing.T) {
			result := request(asAgent, searchPath+"?scope=name&q=Report.pdf", "")
			var found documents.SearchResult
			if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &found) != nil || len(found.Items) != 1 ||
				found.Items[0].ID != pdfID || found.Items[0].Extension != "pdf" {
				t.Fatalf("search did not return the expected PDF: HTTP %d, %s", result.Code, result.Body)
			}
			path := "/documents/" + found.Items[0].ID
			content := request(asAgent, path+"/content", "")
			if content.Code != 200 || content.Header().Get("Content-Type") != "application/pdf" || content.Body.String() != pdf {
				t.Fatalf("PDF content: HTTP %d, %s", content.Code, content.Body)
			}

			part := request(asAgent, path+"/content", "bytes=0-4")
			if part.Code != 206 || part.Body.String() != "%PDF-" || part.Header().Get("Content-Range") != fmt.Sprintf("bytes 0-4/%d", len(pdf)) {
				t.Fatalf("PDF byte range: HTTP %d, %s", part.Code, part.Body)
			}
			download := request(asAgent, path+"/download", "")
			if download.Code != 200 || download.Body.String() != pdf || !strings.HasPrefix(download.Header().Get("Content-Disposition"), "attachment;") {
				t.Fatalf("download original: HTTP %d", download.Code)
			}
			if out := request(asAgent, "/documents/"+textID+"/content", ""); out.Code != 404 {
				t.Fatalf("non-PDF was served inline: HTTP %d", out.Code)
			}
		})
	}

	revokeShare()
	for _, asAgent := range []bool{false, true} {
		if out := request(asAgent, "/documents/"+pdfID+"/content", "bytes=0-4"); out.Code != 404 {
			t.Fatalf("PDF remained accessible after revoking permissions (agent=%v): HTTP %d", asAgent, out.Code)
		}
	}
}
