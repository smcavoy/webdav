package lib

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// fileETag returns the entity tag of a file, the same way that the WebDAV
// handler computes it.
func fileETag(info os.FileInfo) string {
	return fmt.Sprintf(`"%x%x"`, info.ModTime().UnixNano(), info.Size())
}

// parseETags parses the value of an If-Match or If-None-Match header. Weak
// tags are returned with their "W/" prefix.
func parseETags(header string) (tags []string, any bool) {
	for {
		header = strings.TrimLeft(header, " \t,")
		if header == "" {
			return tags, any
		}

		if header[0] == '*' {
			any = true
			header = header[1:]
			continue
		}

		start := 0
		if strings.HasPrefix(header, "W/") {
			start = 2
		}
		if len(header) <= start || header[start] != '"' {
			// Malformed, ignore the remainder.
			return tags, any
		}

		end := strings.IndexByte(header[start+1:], '"')
		if end < 0 {
			return tags, any
		}
		end += start + 2

		tags = append(tags, header[:end])
		header = header[end:]
	}
}

// hasPreconditions tells whether the request has conditional headers.
func hasPreconditions(r *http.Request) bool {
	return r.Header.Get("If-Match") != "" ||
		r.Header.Get("If-None-Match") != "" ||
		r.Header.Get("If-Unmodified-Since") != ""
}

// checkPreconditions evaluates the conditional headers of a state-changing
// request (RFC 7232) against the current state of the resource, where info is
// nil if it does not exist.
func checkPreconditions(r *http.Request, info os.FileInfo) bool {
	etag := ""
	if info != nil {
		etag = fileETag(info)
	}

	if values := r.Header.Values("If-Match"); len(values) > 0 {
		tags, any := parseETags(strings.Join(values, ","))
		matched := any && info != nil
		for _, tag := range tags {
			// Strong comparison: weak tags never match.
			if info != nil && tag == etag {
				matched = true
			}
		}
		if !matched {
			return false
		}
	} else if value := r.Header.Get("If-Unmodified-Since"); value != "" && info != nil {
		if t, err := http.ParseTime(value); err == nil && info.ModTime().Truncate(time.Second).After(t) {
			return false
		}
	}

	if values := r.Header.Values("If-None-Match"); len(values) > 0 && info != nil {
		tags, any := parseETags(strings.Join(values, ","))
		if any {
			return false
		}
		for _, tag := range tags {
			// Weak comparison.
			if strings.TrimPrefix(tag, "W/") == etag {
				return false
			}
		}
	}

	return true
}

// pathLocks serializes requests on the same path, such that a precondition
// still holds by the time the request is executed.
type pathLocks struct {
	mu    sync.Mutex
	locks map[string]*pathLock
}

type pathLock struct {
	sync.Mutex
	refs int
}

func (p *pathLocks) lock(name string) (unlock func()) {
	p.mu.Lock()
	if p.locks == nil {
		p.locks = map[string]*pathLock{}
	}
	l, ok := p.locks[name]
	if !ok {
		l = &pathLock{}
		p.locks[name] = l
	}
	l.refs++
	p.mu.Unlock()

	l.Lock()

	return func() {
		l.Unlock()

		p.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(p.locks, name)
		}
		p.mu.Unlock()
	}
}
