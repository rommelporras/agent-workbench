package server

import (
	"embed"
	"io/fs"
)

//go:embed all:static
var embeddedStatic embed.FS

// StaticFS returns the embedded SPA filesystem rooted at static/.
func StaticFS() (fs.FS, error) {
	return fs.Sub(embeddedStatic, "static")
}
