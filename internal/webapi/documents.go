package webapi

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/stuck-lehnert/domainshare/internal/directory"
	"github.com/stuck-lehnert/domainshare/internal/documents"
)

type DocumentAPI struct {
	Sessions  SessionAPI
	Files     documents.Service
	StateRoot string
}

var mailPath = regexp.MustCompile(`^/documents/([a-f0-9]{32})/(mail|mail-thumbnail|attachments(?:/([1-9][0-9]{0,3}))?)$`)
var mailSlots = make(chan struct{}, 3)

func (api DocumentAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header(), false, "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "Nur lesender Zugriff möglich")
		return
	}
	session, ok := api.Sessions.requireSession(w, r, true)
	if !ok {
		return
	}
	params, err := url.ParseQuery(strings.ReplaceAll(r.URL.RawQuery, ";", "%3B"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige Anfrageparameter")
		return
	}
	identity := directory.Identity{SID: session.SID, Username: session.Username, UID: session.UID, Role: session.Role}
	api.ServeIdentity(w, r, r.URL.EscapedPath(), params, identity)
}

// ServeIdentity is shared by browser and agent requests, after their respective
// authentication and authorization checks.
func (api DocumentAPI) ServeIdentity(w http.ResponseWriter, r *http.Request, path string, params url.Values, identity directory.Identity) {
	if api.Files.Catalog == nil || api.Files.Policy == nil {
		writeError(w, http.StatusServiceUnavailable, "Dokumentindex nicht verfügbar")
		return
	}
	ctx := r.Context()
	if path == "/api/documents" {
		result, err := api.Files.Search(ctx, identity, params)
		if err != nil {
			documentError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	operation, ok := strings.CutPrefix(path, "/api")
	if ok {
		if match := mailPath.FindStringSubmatch(operation); match != nil {
			api.serveMail(w, r, identity, match[1], match[2], match[3], params)
			return
		}
	}
	if !ok || !indexedPath.MatchString(operation) {
		documentError(w, os.ErrNotExist)
		return
	}
	id, kind, _ := strings.Cut(strings.TrimPrefix(operation, "/documents/"), "/")
	switch kind {
	case "":
		result, err := api.Files.Detail(ctx, identity, id)
		if err != nil {
			documentError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	case "preview":
		file, err := api.Files.Preview(ctx, identity, id, api.StateRoot)
		if err != nil {
			documentError(w, err)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			documentError(w, err)
			return
		}
		writeFile(w, r, file, info.Size(), "image/jpeg", "", "", false)
	case "download", "content":
		file, document, err := api.Files.Download(ctx, identity, id)
		if err != nil {
			documentError(w, err)
			return
		}
		defer file.Close()
		if kind == "download" {
			writeFile(w, r, file, document.Size, "application/octet-stream", document.Name, "attachment", false)
			return
		}
		// Download returns the public document metadata, without a leading dot.
		if document.Extension != "pdf" {
			documentError(w, os.ErrNotExist)
			return
		}
		writeFile(w, r, file, document.Size, "application/pdf", document.Name, "inline", true)
	}
}

func (api DocumentAPI) serveMail(w http.ResponseWriter, r *http.Request, identity directory.Identity, id, kind, ordinal string, params url.Values) {
	if kind == "mail-thumbnail" {
		data, err := api.Files.MailThumbnail(r.Context(), identity, id, params.Get("v"))
		if err != nil {
			documentError(w, err)
			return
		}
		writeFile(w, r, bytes.NewReader(data), int64(len(data)), "image/jpeg", "", "", false)
		return
	}
	select {
	case mailSlots <- struct{}{}:
		defer func() { <-mailSlots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "E-Mails werden gerade geladen. Bitte erneut versuchen.")
		return
	}
	if kind == "mail" {
		view, err := api.Files.MailPreview(r.Context(), identity, id, params.Get("v"))
		if err != nil {
			documentError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
		return
	}
	attachmentID, _ := strconv.Atoi(ordinal)
	attachments, file, err := api.Files.MailAttachments(r.Context(), identity, id, params.Get("v"), attachmentID)
	if err != nil {
		documentError(w, err)
		return
	}
	if file == nil {
		writeJSON(w, http.StatusOK, attachments)
		return
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		documentError(w, err)
		return
	}
	attachment := attachments[0]
	if params.Get("preview") == "1" {
		switch attachment.Preview {
		case "application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp":
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox; frame-ancestors 'none'")
			writeFile(w, r, file, info.Size(), attachment.Preview, attachment.Name, "inline", false)
		default:
			writeError(w, http.StatusUnsupportedMediaType, "Für diesen Anhang gibt es keine Vorschau")
		}
		return
	}
	writeFile(w, r, file, info.Size(), "application/octet-stream", attachment.Name, "attachment", false)
}

func documentError(w http.ResponseWriter, err error) {
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "Datei nicht verfügbar")
		return
	}
	writeError(w, http.StatusBadRequest, "Dateien konnten nicht geladen werden")
}
