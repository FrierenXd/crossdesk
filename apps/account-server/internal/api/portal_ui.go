package api

import (
	_ "embed"
	"net/http"
)

//go:embed portal.html
var portalHTML []byte

func (s *Server) handlePortalUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(portalHTML)
}
