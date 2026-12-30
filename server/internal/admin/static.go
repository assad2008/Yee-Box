package admin

import (
	"embed"
	"net/http"
	"strings"
)

//go:embed www/*
var wwwFS embed.FS

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	// /boss/ is the canonical console entry; /admin/ remains a legacy alias.
	path := r.URL.Path
	if path == "/admin" || strings.HasPrefix(path, "/admin/") {
		path = "/boss" + strings.TrimPrefix(path, "/admin")
	}
	name := "www/index.html"
	contentType := "text/html; charset=utf-8"
	switch path {
	case "/boss/", "/boss/login":
		name = "www/index.html"
	case "/boss/app.css":
		name, contentType = "www/app.css", "text/css; charset=utf-8"
	case "/boss/app.js":
		name, contentType = "www/app.js", "application/javascript; charset=utf-8"
	case "/boss/favicon.svg":
		name, contentType = "www/favicon.svg", "image/svg+xml"
	default:
		http.NotFound(w, r)
		return
	}
	data, err := wwwFS.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", itoaLen(data))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func itoaLen(b []byte) string {
	n := len(b)
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
