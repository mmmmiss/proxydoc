package render

import (
	"encoding/json"
	"io"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// RenderJSON writes a deterministic, 2-space indented JSON report to w.
func RenderJSON(w io.Writer, r model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
