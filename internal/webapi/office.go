package webapi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/stuck-lehnert/domainshare/internal/accesscontrol"
	"github.com/stuck-lehnert/domainshare/internal/directory"
	"github.com/stuck-lehnert/domainshare/internal/documents"
	"github.com/stuck-lehnert/domainshare/internal/webauth"
)

const officeLockTTL = 30 * time.Minute

var officeDocumentID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// EuroOffice implements the WOPI host and browser gateway for Euro-Office.
type EuroOffice struct {
	Auth   SessionAPI
	Files  documents.Service
	Access *accesscontrol.Service

	public, internal, storage, portal *url.URL
	client                            *http.Client
	proxy                             http.Handler

	mu        sync.Mutex
	tokens    map[string]officeToken
	discovery officeDiscovery
	shards    [64]officeLeaseShard
	thumbs    map[string][]byte
	converts  chan struct{}
}

type officeToken struct {
	id, session string
	edit        bool
	expires     time.Time
}

type officeLeaseShard struct {
	sync.Mutex
	leases map[string]*officeLease
}

type officeLease struct {
	id      string
	lock    *documents.OfficeLock
	expires time.Time
}

func NewEuroOffice(public, internal, storage, portal string) (*EuroOffice, error) {
	if internal == "" {
		internal = public
	}
	parse := func(value string, https, allowPath bool) (*url.URL, error) {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
			parsed.RawPath != "" || parsed.ForceQuery || (parsed.Scheme != "https" && (https || parsed.Scheme != "http")) {
			return nil, errors.New("invalid Euro-Office server URL")
		}
		parsed.Path = strings.TrimSuffix(parsed.Path, "/")
		if parsed.Path != "" && (!allowPath || parsed.Path != OfficeProxyPath) {
			return nil, errors.New("invalid Euro-Office proxy path")
		}
		return parsed, nil
	}
	publicURL, err := parse(public, true, true)
	if err != nil {
		return nil, err
	}
	internalURL, err := parse(internal, false, false)
	if err != nil {
		return nil, err
	}
	storageURL, err := parse(storage, true, false)
	if err != nil {
		return nil, err
	}
	portalURL, err := parse(portal, true, false)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(publicURL.Host, portalURL.Host) != (publicURL.Path == OfficeProxyPath) {
		return nil, errors.New("Euro-Office expects the portal origin with /office or a separate origin")
	}
	office := &EuroOffice{public: publicURL, internal: internalURL, storage: storageURL, portal: portalURL, tokens: make(map[string]officeToken),
		thumbs: make(map[string][]byte), converts: make(chan struct{}, 2),
		client: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	office.proxy = office.newProxy()
	return office, nil
}

func (office *EuroOffice) allowedExtensions(ctx context.Context) ([]string, error) {
	discovery, err := office.getDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	return discovery.extensions, nil
}

func (office *EuroOffice) Browser(w http.ResponseWriter, r *http.Request) {
	if id, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/office/thumbnail/"); ok && r.Method == http.MethodGet && officeDocumentID.MatchString(id) {
		office.thumbnail(w, r, id)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/office" {
		if _, ok := office.Auth.requireSession(w, r, true); !ok {
			return
		}
		extensions, err := office.allowedExtensions(r.Context())
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "Euro-Office ist nicht erreichbar")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"extensions": extensions})
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/api/office/session" {
		http.NotFound(w, r)
		return
	}
	if !office.Auth.allowJSONWrite(w, r) {
		return
	}
	session, ok := office.Auth.requireSession(w, r, true)
	if !ok || !office.Auth.requireCSRF(w, r, session) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		ID   string `json:"id"`
		Mode string `json:"mode"`
	}
	if err := readOfficeJSON(r, &input); err != nil || !officeDocumentID.MatchString(input.ID) ||
		(input.Mode != "open" && input.Mode != "view" && input.Mode != "edit") {
		writeError(w, http.StatusBadRequest, "Ungültige Office-Anfrage")
		return
	}
	file, err := office.Files.OpenOffice(r.Context(), session.Identity, input.ID)
	if err != nil {
		documentError(w, err)
		return
	}
	defer file.File.Close()
	if file.Size <= 0 || file.Size > documents.OfficeMaxBytes {
		writeError(w, http.StatusBadRequest, "Diese Dateigröße wird von Euro-Office nicht unterstützt")
		return
	}
	discovery, err := office.getDiscovery(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "Euro-Office ist nicht erreichbar")
		return
	}
	canEdit := office.Access != nil && file.Writable && officeWritableFormat(file.Extension) && discovery.actions["edit:"+file.Extension] != ""
	mode := input.Mode
	if mode == "open" {
		mode = "view"
		if officeExcelFormat(file.Extension) {
			canEdit = canEdit && office.canOpenForEdit(r.Context(), session.Identity, file)
			if canEdit {
				mode = "edit"
			}
		}
	}
	edit := mode == "edit"
	if edit && !canEdit {
		writeError(w, http.StatusForbidden, "Diese Datei kann nur gelesen werden")
		return
	}
	action := discovery.actions[mode+":"+file.Extension]
	if action == "" {
		writeError(w, http.StatusNotFound, "Dateityp wird von Euro-Office nicht unterstützt")
		return
	}
	base := *office.public
	base.Path += action
	query := url.Values{"WOPISrc": {office.storage.String() + "/wopi/files/" + input.ID}, "ui": {"de-DE"}, "lang": {"de-DE"}}
	base.RawQuery = query.Encode()
	expires := time.Unix(session.ExpiresAt, 0)
	var secret [32]byte
	rand.Read(secret[:])
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	office.mu.Lock()
	if len(office.tokens) >= 4096 {
		office.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "Zu viele offene Office-Sitzungen")
		return
	}
	office.tokens[token] = officeToken{id: input.ID, session: webauth.RequestToken(r), expires: expires, edit: edit}
	office.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"url": base.String(), "token": token, "expires": expires.UnixMilli(),
		"mode": mode, "showEditButton": mode == "view" && canEdit && !officeExcelFormat(file.Extension), "canEdit": canEdit})
}

func officeExcelFormat(extension string) bool {
	switch extension {
	case "xls", "xlsx", "xlsm", "xlsb":
		return true
	}
	return false
}

func (office *EuroOffice) canOpenForEdit(ctx context.Context, identity directory.Identity, file documents.OfficeFile) bool {
	shard := office.shard(file.ID)
	shard.Lock()
	defer shard.Unlock()
	if lease := shard.activeLease(file.ID); lease != nil {
		if lease.lock.Matches(file) {
			return true
		}
		// A collaborator may have saved while this open request was waiting.
		// Check the newly published inode under the same lease lock.
		current, err := office.Files.OpenOffice(ctx, identity, file.ID)
		if err != nil {
			return false
		}
		defer current.File.Close()
		return current.Writable && lease.lock.Matches(current)
	}
	return file.CanAcquireOfficeLock()
}

func officeWritableFormat(extension string) bool {
	switch extension {
	case "docx", "xlsx", "pptx", "odt", "ods", "odp":
		return true
	}
	return false
}

func (office *EuroOffice) WOPI(w http.ResponseWriter, r *http.Request) {
	const prefix = "/wopi/files/"
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), prefix)
	id, operation, slash := strings.Cut(path, "/")
	if !ok || !officeDocumentID.MatchString(id) || (slash && operation != "contents") {
		http.NotFound(w, r)
		return
	}
	accessToken := r.URL.Query().Get("access_token")
	office.mu.Lock()
	token, ok := office.tokens[accessToken]
	office.mu.Unlock()
	if !ok || token.id != id || !time.Now().Before(token.expires) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	discovery, err := office.getDiscovery(r.Context())
	if err != nil || !office.validProof(r, accessToken, discovery.proof, discovery.oldProof) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	session, err := office.Auth.Sessions.Verify(r.Context(), token.session, true)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet {
		office.readWOPI(w, r, session, token, operation)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !token.edit || office.Access == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	office.writeWOPI(w, r, session, id, operation)
}

func (office *EuroOffice) readWOPI(w http.ResponseWriter, r *http.Request, session webauth.Session, token officeToken, operation string) {
	file, err := office.Files.OpenOffice(r.Context(), session.Identity, token.id)
	if err != nil || file.Size > documents.OfficeMaxBytes {
		if file.File != nil {
			_ = file.File.Close()
		}
		w.WriteHeader(http.StatusNotFound)
		return
	}
	defer file.File.Close()
	w.Header().Set("X-WOPI-ItemVersion", file.Version)
	if operation == "contents" {
		writeFile(w, r, file.File, file.Size, "application/octet-stream", "", "", false)
		return
	}
	writable := token.edit && file.Writable && officeWritableFormat(file.Extension)
	writeJSON(w, http.StatusOK, map[string]any{
		"BaseFileName": file.Name, "Size": file.Size, "Version": file.Version,
		"LastModifiedTime": file.ModifiedTime().Format(time.RFC3339Nano),
		"OwnerId":          file.SourceID, "UserId": session.SID, "UserFriendlyName": session.Username,
		"UserCanWrite": writable, "ReadOnly": !writable, "SupportsLocks": office.Access != nil, "SupportsUpdate": office.Access != nil,
		"SupportsGetLock": office.Access != nil, "UserCanNotWriteRelative": true,
		"PostMessageOrigin": office.portal.String(), "ClosePostMessage": true,
	})
}

func (office *EuroOffice) shard(id string) *officeLeaseShard {
	return &office.shards[(int(id[0])*31+int(id[1]))%len(office.shards)]
}

// activeLease is called with the shard locked.
func (shard *officeLeaseShard) activeLease(id string) *officeLease {
	lease := shard.leases[id]
	if lease != nil && !time.Now().Before(lease.expires) {
		lease.lock.Close()
		delete(shard.leases, id)
		return nil
	}
	return lease
}

func wopiConflict(w http.ResponseWriter, lock string) {
	w.Header().Set("X-WOPI-Lock", lock)
	w.WriteHeader(http.StatusConflict)
}

func (office *EuroOffice) writeWOPI(w http.ResponseWriter, r *http.Request, session webauth.Session, id, operation string) {
	override, requested := r.Header.Get("X-WOPI-Override"), r.Header.Get("X-WOPI-Lock")
	if len(requested) > 1024 || (override != "GET_LOCK" && requested == "") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if (operation == "contents") != (override == "PUT") {
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	shard := office.shard(id)
	shard.Lock()
	defer shard.Unlock()
	lease := shard.activeLease(id)
	match := ""
	if lease != nil {
		match = lease.id
	}
	previous := requested
	if old := r.Header.Get("X-WOPI-OldLock"); override == "LOCK" && old != "" {
		if lease == nil || len(old) > 1024 {
			wopiConflict(w, match)
			return
		}
		previous = old
	}
	if override != "GET_LOCK" && previous != match && (lease != nil || override != "LOCK" || previous != requested) {
		wopiConflict(w, match)
		return
	}

	var version, lastModified string
	err := office.withOfficeMutation(r.Context(), func(mutation *accesscontrol.Mutation) error {
		file, err := office.Files.OpenOffice(r.Context(), session.Identity, id)
		if err != nil {
			return err
		}
		defer file.File.Close()
		if !file.Writable || !officeWritableFormat(file.Extension) || file.Size > documents.OfficeMaxBytes {
			return os.ErrNotExist
		}
		version = file.Version
		switch override {
		case "GET_LOCK":
			w.Header().Set("X-WOPI-Lock", match)
		case "LOCK":
			if lease != nil && !lease.lock.Matches(file) {
				return documents.ErrOfficeConflict
			}
			if lease == nil {
				lock, err := file.Lock(r.Context(), mutation.PrepareOfficeFile)
				if err != nil {
					return err
				}
				lease = &officeLease{lock: lock}
				if shard.leases == nil {
					shard.leases = make(map[string]*officeLease)
				}
				shard.leases[id] = lease
			}
			lease.id, lease.expires = requested, time.Now().Add(officeLockTTL)
		case "REFRESH_LOCK":
			lease.expires = time.Now().Add(officeLockTTL)
		case "UNLOCK":
			lease.lock.Close()
			delete(shard.leases, id)
		case "PUT":
			if sent, err := time.Parse(time.RFC3339Nano, r.Header.Get("X-LOOL-WOPI-Timestamp")); err == nil && !sent.Equal(file.ModifiedTime()) {
				return documents.ErrOfficeConflict
			}
			version, err = file.Replace(r.Context(), r.Body, lease.lock, mutation.PrepareOfficeFile)
			if err != nil {
				return err
			}
			saved, err := office.Files.OpenOffice(r.Context(), session.Identity, id)
			if err != nil {
				return err
			}
			defer saved.File.Close()
			lastModified = saved.ModifiedTime().Format(time.RFC3339Nano)
		default:
			return errOfficeOperation
		}
		return nil
	})
	switch {
	case err == nil:
		w.Header().Set("X-WOPI-ItemVersion", version)
		if lastModified != "" {
			writeJSON(w, http.StatusOK, map[string]string{"LastModifiedTime": lastModified})
		} else {
			w.WriteHeader(http.StatusOK)
		}
	case errors.Is(err, os.ErrNotExist), errors.Is(err, os.ErrPermission):
		w.WriteHeader(http.StatusNotFound)
	case errors.Is(err, documents.ErrOfficeConflict):
		wopiConflict(w, match)
	case errors.Is(err, errOfficeOperation):
		w.WriteHeader(http.StatusNotImplemented)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (office *EuroOffice) withOfficeMutation(ctx context.Context, work func(*accesscontrol.Mutation) error) error {
	// An unrelated Office save or a folder reconciliation may briefly hold
	// the shared lock. Retry acquisition before any request body is consumed.
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	interval := time.NewTicker(100 * time.Millisecond)
	defer interval.Stop()
	for {
		started := false
		err := office.Access.WithMutation(ctx, func(mutation *accesscontrol.Mutation) error {
			started = true
			return work(mutation)
		})
		var busy accesscontrol.Conflict
		if started || !errors.As(err, &busy) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return err
		case <-interval.C:
		}
	}
}

var errOfficeOperation = errors.New("WOPI operation not supported")

// Run releases expired leases and invalidates unused browser capabilities.
func (office *EuroOffice) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			office.expire(time.Time{}, true)
			return
		case now := <-tick.C:
			office.expire(now, false)
		}
	}
}

func (office *EuroOffice) expire(now time.Time, all bool) {
	office.mu.Lock()
	for key, token := range office.tokens {
		if all || !now.Before(token.expires) {
			delete(office.tokens, key)
		}
	}
	office.mu.Unlock()
	for i := range office.shards {
		shard := &office.shards[i]
		shard.Lock()
		for key, lease := range shard.leases {
			if all || !now.Before(lease.expires) {
				lease.lock.Close()
				delete(shard.leases, key)
			}
		}
		shard.Unlock()
	}
}

// validProof is implemented alongside discovery because the public key comes
// from the trusted Euro-Office service.
type officeDiscovery struct {
	actions         map[string]string
	extensions      []string
	proof, oldProof *rsa.PublicKey
	expires         time.Time
}
