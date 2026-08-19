package adminapi

import (
	"embed"
	"io/fs"
	"net/http"
)

// The panel is compiled into the binary: there is no asset directory to ship,
// mount or keep in sync with the image.
//
//go:embed ui/index.html ui/app.css ui/app.js
var uiFS embed.FS

func uiHandler() http.Handler {
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		// The embed directive above guarantees the directory exists.
		panic(err)
	}
	return http.FileServerFS(sub)
}
