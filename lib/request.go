package lib

import (
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
)

type request struct {
	method string
	// path and destination are always clean, absolute and without trailing
	// slash (except for the root), so they match what the file system resolves.
	path        string
	destination string
	// srcDir and dstDir tell whether path and destination are (or will be)
	// directories.
	srcDir bool
	dstDir bool
}

func newRequest(r *http.Request, prefix string) (*request, error) {
	ctx := &request{
		method: r.Method,
	}

	if destination := r.Header.Get("Destination"); destination != "" {
		u, err := url.Parse(destination)
		if err != nil {
			return nil, errors.New("invalid destination header")
		}

		ctx.destination, err = stripPrefix(u.Path, prefix)
		if err != nil {
			return nil, err
		}
	}

	var err error
	ctx.path, err = stripPrefix(r.URL.Path, prefix)
	if err != nil {
		return nil, err
	}

	return ctx, nil
}

// stripPrefix removes the prefix from p and normalizes the result the same
// way [webdav.Dir] does, such that permission rules are evaluated against the
// path that is actually accessed (e.g., no ".." or duplicate slashes).
func stripPrefix(p, prefix string) (string, error) {
	if prefix != "" {
		stripped := strings.TrimPrefix(p, prefix)
		if len(stripped) >= len(p) {
			return "", errors.New("invalid url prefix")
		}
		p = stripped
	}

	return path.Clean("/" + p), nil
}
