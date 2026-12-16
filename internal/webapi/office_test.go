package webapi

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuck-lehnert/domainshare/internal/accesscontrol"
	"github.com/stuck-lehnert/domainshare/internal/directory"
	"github.com/stuck-lehnert/domainshare/internal/documents"
	"github.com/stuck-lehnert/domainshare/internal/sambaacl"
	"github.com/stuck-lehnert/domainshare/internal/state"
	"github.com/stuck-lehnert/domainshare/internal/webauth"
	"golang.org/x/sys/unix"
)

const officeFixtureID = "0123456789abcdef0123456789abcdef"
const officeFixtureSID = "S-1-5-21-1-2-3-"

type officeFixtureACL struct{}

func (officeFixtureACL) SetACLFD(context.Context, *os.File, sambaacl.Descriptor) error { return nil }

func makeOfficeFixture(t *testing.T, office *EuroOffice, content []byte) string {
	t.Helper()
	ctx, root := t.Context(), t.TempDir()
	dataRoot := filepath.Join(root, "data")
	folder := filepath.Join(dataRoot, "Shared")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	policy, err := state.Open(ctx, filepath.Join(root, "policy.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = policy.Close() })
	access, err := accesscontrol.New(policy, accesscontrol.Config{GroupRoot: dataRoot,
		ArchiveRoot: filepath.Join(root, "archive"), LockPath: filepath.Join(root, "reconcile.lock"),
		AdminSID: officeFixtureSID + "512", ACLWriter: officeFixtureACL{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := access.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Exec(`INSERT INTO shares(objectGUID,samAccountName,shareName,path,createdAt,lastSeenAt,isActive)
		VALUES('shared','shared','Shared',?,datetime('now'),datetime('now'),1)`, folder); err != nil {
		t.Fatal(err)
	}
	for _, user := range []struct {
		sid, name string
		level     int
	}{{"1101", "Alice", 2}, {"1102", "Bob", 2}, {"1103", "Reader", 1}} {
		sid := officeFixtureSID + user.sid
		if _, err := policy.Exec(`INSERT INTO access_users VALUES(?,?,?);`, sid, user.name, user.name); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Exec(`INSERT INTO folder_permissions VALUES('shared','user',?,?);`, sid, user.level); err != nil {
			t.Fatal(err)
		}
	}
	catalog, err := documents.OpenCatalog(ctx, filepath.Join(root, "catalog"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = catalog.Close() })
	if _, err := catalog.Exec(`INSERT INTO document_sources(id,kind,label,root) VALUES('data:shared','data','Shared',?)`, folder); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(folder, "Sample.docx")
	if err := os.WriteFile(file, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var info unix.Stat_t
	if err := unix.Stat(file, &info); err != nil {
		t.Fatal(err)
	}
	fingerprint := fmt.Sprintf("%d:%d:%d:%d:%d", info.Dev, info.Ino, info.Size, info.Mtim.Nano(), info.Ctim.Nano())
	if _, err := catalog.Exec(`INSERT INTO documents(id,source_id,path,name,extension,size,modified,fingerprint)
		VALUES (?,'data:shared','Sample.docx','Sample.docx','.docx',?,?,?)`, officeFixtureID, len(content), info.Mtim.Sec, fingerprint); err != nil {
		t.Fatal(err)
	}
	resolve := func(ctx context.Context, sid string) (directory.Identity, error) {
		var name string
		err := policy.QueryRowContext(ctx, `SELECT name FROM access_users WHERE sid=?`, sid).Scan(&name)
		return directory.Identity{SID: sid, Username: name, Role: "user"}, err
	}
	sessions, err := webauth.New(ctx, policy, strings.Repeat("synthetic-fixture-key", 4), time.Hour, time.Minute, resolve)
	if err != nil {
		t.Fatal(err)
	}
	origins, err := webauth.NewOrigins(office.portal.String())
	if err != nil {
		t.Fatal(err)
	}
	office.Auth, office.Access = SessionAPI{Sessions: sessions, Origins: origins}, access
	office.Files = documents.Service{Catalog: catalog, Policy: policy, DataRoot: dataRoot, PrivateRoot: filepath.Join(root, "private")}
	return file
}

func makeOfficeDocx(t *testing.T, text string) []byte {
	t.Helper()
	var content bytes.Buffer
	zipper := zip.NewWriter(&content)
	for name, data := range map[string]string{
		"[Content_Types].xml": `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
		"_rels/.rels":         `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`,
		"word/document.xml":   `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` + text + `</w:t></w:r></w:p></w:body></w:document>`,
	} {
		entry, err := zipper.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipper.Close(); err != nil {
		t.Fatal(err)
	}
	return content.Bytes()
}

type officeTestLaunch struct {
	Token, URL, Mode string
	ShowEditButton   bool
}

func launchOfficeTest(t *testing.T, office *EuroOffice, sid, username, mode string, want int) officeTestLaunch {
	t.Helper()
	browserToken, session, err := office.Auth.Sessions.Issue(t.Context(), directory.Identity{SID: officeFixtureSID + sid, Username: username, Role: "user"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://files.example.test/api/office/session", strings.NewReader(fmt.Sprintf(`{"id":%q,"mode":%q}`, officeFixtureID, mode)))
	request.AddCookie(&http.Cookie{Name: webauth.CookieName, Value: browserToken})
	request.Header.Set("Origin", "https://files.example.test")
	request.Header.Set("X-CSRF-Token", office.Auth.Sessions.CSRF(session))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	office.Browser(response, request)
	if response.Code != want {
		t.Fatalf("launch %s %s: %d %s", username, mode, response.Code, response.Body)
	}
	var body officeTestLaunch
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestEuroOfficeOpensExcelAccordingToNativeLock(t *testing.T) {
	const portal = "https://files.example.test"
	office, err := NewEuroOffice(portal+OfficeProxyPath, "http://euro-office", portal+":8443", portal)
	if err != nil {
		t.Fatal(err)
	}
	path := makeOfficeFixture(t, office, makeOfficeDocx(t, "fixture"))
	const name = "Sample.xlsx"
	if err := os.Rename(path, filepath.Join(filepath.Dir(path), name)); err != nil {
		t.Fatal(err)
	}
	if _, err := office.Files.Catalog.Exec(`UPDATE documents SET name=?,path=?,extension='.xlsx' WHERE id=?`, name, name, officeFixtureID); err != nil {
		t.Fatal(err)
	}
	office.discovery = officeDiscovery{actions: map[string]string{
		"view:xlsx": "/hosting/wopi/cell/view",
		"edit:xlsx": "/hosting/wopi/cell/edit",
	}, expires: time.Now().Add(time.Hour)}

	check := func(sid, username, want string) {
		t.Helper()
		result := launchOfficeTest(t, office, sid, username, "open", http.StatusOK)
		address, err := url.Parse(result.URL)
		if err != nil || result.Mode != want || address.Host != "files.example.test" ||
			address.Path != OfficeProxyPath+"/hosting/wopi/cell/"+want || result.ShowEditButton ||
			address.Query().Get("WOPISrc") != portal+":8443/wopi/files/"+officeFixtureID ||
			office.tokens[result.Token].edit != (want == "edit") {
			t.Fatalf("open Excel with %s: mode=%q URL=%q edit button=%v (%v)", username, result.Mode, result.URL, result.ShowEditButton, err)
		}
	}
	check("1101", "Alice", "edit")
	check("1103", "Reader", "view")
	for _, marker := range []string{"~$" + name, ".~lock." + name + "#"} {
		foreign := filepath.Join(filepath.Dir(path), marker)
		if err := os.WriteFile(foreign, []byte("Native editor"), 0o600); err != nil {
			t.Fatal(err)
		}
		check("1101", "Alice", "view")
		if body, err := os.ReadFile(foreign); err != nil || string(body) != "Native editor" {
			t.Fatalf("foreign marker was modified: %q (%v)", body, err)
		}
		if err := os.Remove(foreign); err != nil {
			t.Fatal(err)
		}
	}
	file, err := office.Files.OpenOffice(t.Context(), directory.Identity{SID: officeFixtureSID + "1101", Username: "Alice", Role: "user"}, officeFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	defer file.File.Close()
	err = office.Access.WithMutation(t.Context(), func(mutation *accesscontrol.Mutation) error {
		lock, err := file.Lock(t.Context(), mutation.PrepareOfficeFile)
		if err != nil {
			return err
		}
		office.shard(officeFixtureID).leases = map[string]*officeLease{
			officeFixtureID: {id: "shared-workbook", lock: lock, expires: time.Now().Add(time.Minute)},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer office.expire(time.Time{}, true)
	check("1102", "Bob", "edit")
}

func TestEuroOfficePathGateway(t *testing.T) {
	const portal = "https://files.example.test"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/9.3.8-a1/web-apps/client.html?lang=de" ||
			r.Header.Get("X-Forwarded-Host") != "files.example.test/office" ||
			r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("X-Forwarded-Prefix") != "" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected upstream request: %s (%v)", r.URL.RequestURI(), r.Header)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "script-src 'self'; frame-ancestors 'none'")
		w.Header().Set("Set-Cookie", "upstream=ignored")
		w.Header().Set("Service-Worker-Allowed", "/")
		_, _ = io.WriteString(w, "<html>Office</html>")
	}))
	defer upstream.Close()
	office, err := NewEuroOffice(portal+OfficeProxyPath, upstream.URL, portal, portal)
	if err != nil {
		t.Fatal(err)
	}
	makeOfficeFixture(t, office, makeOfficeDocx(t, "fixture"))
	token, _, err := office.Auth.Sessions.Issue(t.Context(), directory.Identity{SID: officeFixtureSID + "1101", Username: "Alice", Role: "user"})
	if err != nil {
		t.Fatal(err)
	}
	const editor = "/office/9.3.8-a1/web-apps/client.html?lang=de"
	for _, trial := range []struct {
		path, origin string
		auth         bool
		want         int
	}{
		{editor, portal, false, http.StatusUnauthorized},
		{editor, "https://elsewhere.test", true, http.StatusForbidden},
		{"/office/admin", portal, true, http.StatusNotFound},
		{"/office/web-apps/%2e%2e/internal/settings", portal, true, http.StatusNotFound},
		{editor, portal, true, http.StatusOK},
	} {
		r := httptest.NewRequest(http.MethodGet, portal+trial.path, nil)
		r.Header.Set("Origin", trial.origin)
		r.Header.Set("X-Forwarded-Prefix", "/untrusted")
		if trial.auth {
			r.AddCookie(&http.Cookie{Name: webauth.CookieName, Value: token})
		}
		w := httptest.NewRecorder()
		setSecurityHeaders(w.Header(), false, "no-store")
		office.Proxy().ServeHTTP(w, r)
		if w.Code != trial.want {
			t.Fatalf("%s: got %d, want %d", trial.path, w.Code, trial.want)
		}
		if trial.want == http.StatusOK {
			policy := strings.Join(w.Header().Values("Content-Security-Policy"), "; ")
			if policy != "script-src 'self'; frame-ancestors 'self'" ||
				w.Header().Get("Set-Cookie") != "" || w.Header().Get("Service-Worker-Allowed") != "" {
				t.Fatal("proxy did not preserve the editor CSP and isolate response headers")
			}
		}
	}
}

func TestEuroOfficeWOPISharedLock(t *testing.T) {
	office, err := NewEuroOffice("https://office.example.test", "http://euro-office", "https://files.example.test", "https://files.example.test")
	if err != nil {
		t.Fatal(err)
	}
	original := makeOfficeDocx(t, "original")
	file := makeOfficeFixture(t, office, original)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	xml := fmt.Sprintf(`<wopi-discovery><net-zone name="external-http"><app><action name="view" ext="docx" urlsrc="http://euro-office/hosting/wopi/word/view?"/><action name="edit" ext="docx" urlsrc="http://euro-office/hosting/wopi/word/edit?"/></app></net-zone><proof-key modulus="%s" exponent="AQAB"/></wopi-discovery>`, base64.StdEncoding.EncodeToString(key.N.Bytes()))
	office.discovery, err = parseOfficeDiscovery(strings.NewReader(xml))
	if err != nil {
		t.Fatal(err)
	}
	office.discovery.expires = time.Now().Add(time.Hour)

	word := launchOfficeTest(t, office, "1101", "Alice", "open", http.StatusOK)
	if word.Mode != "view" || !word.ShowEditButton {
		t.Fatal("Word no longer opens with a preview and an edit button")
	}
	alice := launchOfficeTest(t, office, "1101", "Alice", "edit", http.StatusOK)
	bob := launchOfficeTest(t, office, "1102", "Bob", "edit", http.StatusOK)
	viewer := launchOfficeTest(t, office, "1103", "Reader", "view", http.StatusOK)
	launchOfficeTest(t, office, "1103", "Reader", "edit", http.StatusForbidden)
	if alice.URL != bob.URL || alice.Token == bob.Token {
		t.Fatal("co-editors did not get separate credentials for the same WOPI source")
	}

	call := func(token, operation, lock string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		method, suffix := http.MethodGet, ""
		if operation != "" && operation != "READ" {
			method = http.MethodPost
		}
		if operation == "READ" || operation == "PUT" {
			suffix = "/contents"
		}
		address := "https://files.example.test/wopi/files/" + officeFixtureID + suffix + "?access_token=" + url.QueryEscape(token)
		r := httptest.NewRequest(method, address, bytes.NewReader(body))
		stamp := time.Now().Unix()*10000000 + 621355968000000000
		r.Header.Set("X-WOPI-TimeStamp", fmt.Sprint(stamp))
		r.Header.Set("X-WOPI-Override", operation)
		r.Header.Set("X-WOPI-Lock", lock)
		var signed bytes.Buffer
		for _, value := range []string{token, strings.ToUpper(address)} {
			_ = binary.Write(&signed, binary.BigEndian, uint32(len(value)))
			signed.WriteString(value)
		}
		_ = binary.Write(&signed, binary.BigEndian, uint32(8))
		_ = binary.Write(&signed, binary.BigEndian, stamp)
		digest := sha256.Sum256(signed.Bytes())
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-WOPI-Proof", base64.StdEncoding.EncodeToString(signature))
		w := httptest.NewRecorder()
		office.WOPI(w, r)
		if w.Code != want {
			t.Fatalf("WOPI %s: %d, want %d (%s)", operation, w.Code, want, w.Body)
		}
		return w
	}
	call(alice.Token, "LOCK", "shared-lease", nil, 200)
	call(bob.Token, "LOCK", "shared-lease", nil, 200)
	if got := call(bob.Token, "LOCK", "another-session", nil, 409).Header().Get("X-WOPI-Lock"); got != "shared-lease" {
		t.Fatalf("active lock = %q", got)
	}
	call(viewer.Token, "PUT", "shared-lease", original, 404)
	identity := directory.Identity{SID: officeFixtureSID + "1101", Username: "Alice", Role: "user"}
	beforeSave, err := office.Files.OpenOffice(t.Context(), identity, officeFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	defer beforeSave.File.Close()
	updated := makeOfficeDocx(t, "edited collaboratively")
	call(bob.Token, "PUT", "shared-lease", updated, 200)
	if !office.canOpenForEdit(t.Context(), identity, beforeSave) {
		t.Fatal("an open request starting before a save could no longer join its own editing session")
	}
	if read := call(alice.Token, "READ", "", nil, 200); !bytes.Equal(read.Body.Bytes(), updated) {
		t.Fatal("WOPI immediately served stale bytes after saving")
	}
	call(alice.Token, "UNLOCK", "shared-lease", nil, 200)
	if _, err := os.Stat(filepath.Join(filepath.Dir(file), ".~lock.Sample.docx#")); !os.IsNotExist(err) {
		t.Fatalf("unlock left the native lock: %v", err)
	}
	if _, err := office.Files.Policy.Exec(`UPDATE folder_permissions SET level=0 WHERE principalId=?`, officeFixtureSID+"1102"); err != nil {
		t.Fatal(err)
	}
	call(bob.Token, "READ", "", nil, 404)
}
