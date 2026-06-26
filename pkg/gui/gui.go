package gui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static/*
var staticFS embed.FS

// FileServer returns an http.Handler serving the embedded static assets.
func FileServer() http.Handler {
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	return http.FileServer(http.FS(subFS))
}

// ServeIndex serves the index.html file.
func ServeIndex(w http.ResponseWriter, r *http.Request) {
	indexBytes, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "Index file not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(indexBytes)
}
