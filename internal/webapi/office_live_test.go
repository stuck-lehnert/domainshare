package webapi

import (
	"archive/zip"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stuck-lehnert/domainshare/internal/directory"
	"github.com/stuck-lehnert/domainshare/internal/webauth"
)

// Runs an isolated test portal with synthetic identities, disposable files and
// the real Euro-Office service. This fixture is absent from the shipped binary.
func TestEuroOfficeBrowserFixture(t *testing.T) {
	if os.Getenv("DOMAINSHARE_OFFICE_BROWSER_FIXTURE") != "true" {
		t.Skip("requires an isolated Euro-Office container and browser")
	}
	const portal = "https://office-fixture.test:18443"
	office, err := NewEuroOffice(portal+OfficeProxyPath, "http://euro-office", portal, portal)
	if err != nil {
		t.Fatal(err)
	}
	file := makeOfficeFixture(t, office, makeOfficeDocx(t, "DomainShare fixture"))
	fixtureAuth := func(w http.ResponseWriter, r *http.Request) {
		sid, username := "1101", "Alice"
		if r.URL.Query().Get("user") == "Bob" {
			sid, username = "1102", "Bob"
		}
		token, _, err := office.Auth.Sessions.Issue(r.Context(), directory.Identity{SID: officeFixtureSID + sid, Username: username, Role: "user"})
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: webauth.CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/#/documents/"+officeFixtureID, http.StatusSeeOther)
	}
	fixtureSaved := func(w http.ResponseWriter, _ *http.Request) {
		archive, err := zip.OpenReader(file)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		defer archive.Close()
		entry, err := archive.Open("word/document.xml")
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		defer entry.Close()
		_, _ = io.Copy(w, entry)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go office.Run(ctx)
	router := Router{Assets: os.DirFS("/fixture-assets"), Office: office}
	mux := http.NewServeMux()
	mux.HandleFunc("/fixture/auth", fixtureAuth)
	mux.HandleFunc("/fixture/saved", fixtureSaved)
	mux.HandleFunc("/fixture/locked", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := os.Stat(filepath.Join(filepath.Dir(file), ".~lock.Sample.docx#")); err == nil {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	})
	mux.Handle("/api/session", office.Auth)
	mux.HandleFunc("/api/office", office.Browser)
	mux.HandleFunc("/api/office/session", office.Browser)
	mux.HandleFunc("/api/office/thumbnail/", office.Browser)
	mux.Handle("/api/documents", DocumentAPI{Sessions: office.Auth, Files: office.Files})
	mux.Handle("/api/documents/", DocumentAPI{Sessions: office.Auth, Files: office.Files})
	mux.HandleFunc("/wopi/", office.WOPI)
	mux.Handle(OfficeProxyPath+"/", office.Proxy())
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { router.serveAsset(w, r, r.URL.EscapedPath()) })
	if err := ServeHTTPS(ctx, ":18443", "/fixture-tls/cert.pem", "/fixture-tls/key.pem", mux); err != nil {
		t.Fatal(err)
	}
}
