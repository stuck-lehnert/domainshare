package webapi

import (
	"net/http"
	"net/http/httputil"
	"path"
	"regexp"
	"strings"
)

const OfficeProxyPath = "/office"

var officeAssetVersion = regexp.MustCompile(`^/\d+\.\d+\.\d+[.-]\w+/`)

func (office *EuroOffice) SeparateOrigin() bool { return office.public.Path == "" }

func (office *EuroOffice) Proxy() http.Handler { return office.proxy }

func (office *EuroOffice) newProxy() http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(office.internal)
			request.Out.Header.Del("Cookie")
			request.Out.Header.Del("Authorization")
			request.Out.Header.Del("Referer")
			request.Out.Header.Del("X-Forwarded-Prefix")
			// Euro-Office uses this virtual-path form to build client URLs.
			request.Out.Header.Set("X-Forwarded-Host", office.public.Host+office.public.Path)
			request.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		ModifyResponse: func(response *http.Response) error {
			response.Header.Del("Set-Cookie")
			response.Header.Del("Service-Worker-Allowed")
			response.Header.Del("X-Frame-Options")
			if strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") {
				policies := response.Header.Values("Content-Security-Policy")
				response.Header.Del("Content-Security-Policy")
				for _, policy := range policies {
					var remaining []string
					for _, directive := range strings.Split(policy, ";") {
						if directive = strings.TrimSpace(directive); directive != "" && !strings.HasPrefix(strings.ToLower(directive), "frame-ancestors") {
							remaining = append(remaining, directive)
						}
					}
					if len(remaining) != 0 {
						response.Header.Add("Content-Security-Policy", strings.Join(remaining, "; "))
					}
				}
				ancestors := "frame-ancestors 'self'"
				if office.SeparateOrigin() {
					ancestors += " " + office.portal.String()
				}
				response.Header.Add("Content-Security-Policy", ancestors)
			}
			return nil
		},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, office.public.Host) || r.URL.Path == "" || r.URL.Path == "/" ||
			strings.HasPrefix(r.URL.Path, "/admin") || strings.HasPrefix(r.URL.Path, "/example") {
			http.NotFound(w, r)
			return
		}
		if !office.SeparateOrigin() {
			if !officeBrowserPath(r.URL.Path) {
				http.NotFound(w, r)
				return
			}
			if !office.Auth.Origins.Allows(r) {
				writeError(w, http.StatusForbidden, "Nicht vertrauenswürdiger Origin")
				return
			}
		}
		if _, ok := office.Auth.requireSession(w, r, true); !ok {
			return
		}
		// The editor supplies its own CSP. The portal policy would block
		// framing and the editor's initialization code.
		w.Header().Del("Content-Security-Policy")
		proxy.ServeHTTP(w, r)
	})
	if !office.SeparateOrigin() {
		return http.StripPrefix(OfficeProxyPath, handler)
	}
	return handler
}

func officeBrowserPath(uri string) bool {
	clean := strings.TrimSuffix(uri, "/")
	if path.Clean(clean) != clean || strings.ContainsAny(uri, "\\\x00") {
		return false
	}
	if version := officeAssetVersion.FindString(uri); version != "" {
		uri = uri[len(version)-1:]
	}
	switch uri {
	case "/hosting/discovery", "/meta/formats", "/document_editor_service_worker.js", "/plugins.json", "/themes.json":
		return true
	}
	for _, prefix := range []string{
		"/hosting/wopi/", "/web-apps/", "/sdkjs/", "/sdkjs-plugins/",
		"/fonts/", "/dictionaries/", "/doc/", "/cache/files/",
	} {
		if strings.HasPrefix(uri, prefix) {
			return true
		}
	}
	return false
}
