// Package web embeds the approval page: one set of files for the answer page of `offchat ask` and for
// the approval and management pages of `offchat server`.
package web

import "embed"

// FS holds the page. Paths are relative to this directory, for example "approve.html" and "js/approve.js".
//
//go:embed index.html approve.html app.css favicon.svg js
var FS embed.FS
