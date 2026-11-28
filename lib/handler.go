package lib

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/rs/cors"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/webdav"
)

// maxBodySize is the maximum size of the request body for all methods other
// than PUT. Those bodies are small XML documents that are parsed in memory.
const maxBodySize = 1 << 20

type handlerUser struct {
	User
	webdav.Handler
	// raw is the unfiltered file system of the user.
	raw webdav.Dir
}

type Handler struct {
	noPassword  bool
	behindProxy bool
	user        *handlerUser
	users       map[string]*handlerUser
	// dummyHash is compared against when the username is unknown, such that
	// the response time does not reveal which usernames exist.
	dummyHash []byte
	locks     pathLocks
}

func newHandlerUser(c *Config, u User, ls webdav.LockSystem, logFunc func(*http.Request, error)) *handlerUser {
	raw := webdav.Dir(u.Directory)
	fs := Dir{Dir: raw, noSniff: c.NoSniff}

	// With rules, the permissions may differ between a directory and its
	// entries, so hide the entries that cannot be read.
	if len(u.Rules) > 0 {
		perms := u.UserPermissions
		fs.visible = func(name string, isDir bool) bool {
			return perms.Allowed(&request{method: "PROPFIND", path: name, srcDir: isDir}, nil)
		}
	}

	return &handlerUser{
		User: u,
		raw:  raw,
		Handler: webdav.Handler{
			Prefix:     c.Prefix,
			FileSystem: fs,
			LockSystem: &lockSystem{
				LockSystem: ls,
				directory:  u.Directory,
			},
			Logger: logFunc,
		},
	}
}

func NewHandler(c *Config) (http.Handler, error) {
	ls := webdav.NewMemLS()

	logFunc := func(r *http.Request, err error) {
		lZap := getRequestLogger(r, c.BehindProxy)
		lZap.Debug("handle webdav request", zap.String("method", r.Method), zap.String("path", r.URL.Path), zap.Error(err))
	}

	h := &Handler{
		noPassword:  c.NoPassword,
		behindProxy: c.BehindProxy,
		user:        newHandlerUser(c, User{UserPermissions: c.UserPermissions}, ls, logFunc),
		users:       map[string]*handlerUser{},
	}

	for _, u := range c.Users {
		h.users[u.Username] = newHandlerUser(c, u, ls, logFunc)

		if h.dummyHash == nil && !c.NoPassword && strings.HasPrefix(u.Password, "{bcrypt}") {
			hash := []byte(strings.TrimPrefix(u.Password, "{bcrypt}"))
			cost, err := bcrypt.Cost(hash)
			if err != nil {
				return nil, fmt.Errorf("invalid user %q: invalid bcrypt password: %w", u.Username, err)
			}
			h.dummyHash, err = bcrypt.GenerateFromPassword([]byte("dummy"), cost)
			if err != nil {
				return nil, err
			}
		}
	}

	if len(c.Users) == 0 {
		zap.L().Warn("unprotected config: no users have been set, so no authentication will be used")
	}

	if c.NoPassword {
		zap.L().Warn("unprotected config: password check is disabled, only intended when delegating authentication to another service")
	}

	if c.CORS.Enabled {
		return cors.New(cors.Options{
			AllowCredentials:   c.CORS.Credentials,
			AllowedOrigins:     c.CORS.AllowedHosts,
			AllowedMethods:     c.CORS.AllowedMethods,
			AllowedHeaders:     c.CORS.AllowedHeaders,
			ExposedHeaders:     c.CORS.ExposedHeaders,
			OptionsPassthrough: false,
		}).Handler(h), nil
	}

	return h, nil
}

// ServeHTTP determines if the request is for this plugin, and if all prerequisites are met.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user := h.user

	lZap := getRequestLogger(r, h.behindProxy)

	// Files are served with user-controlled content, never let browsers guess.
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// Authentication
	if len(h.users) > 0 {
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)

		// Gets the correct user for this request.
		username, password, ok := r.BasicAuth()
		if !ok {
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		user, ok = h.users[username]
		if !ok {
			if h.dummyHash != nil {
				_ = bcrypt.CompareHashAndPassword(h.dummyHash, []byte(password))
			}

			// Log invalid username
			lZap.Info("invalid username", zap.String("username", username))
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		if !h.noPassword && !user.checkPassword(password) {
			// Log invalid password
			lZap.Info("invalid password", zap.String("username", username))
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}

		// Log successful authorization
		lZap.Info("user authorized", zap.String("username", username))
	}

	// Convert the HTTP request into an internal request type
	req, err := newRequest(r, h.user.Prefix)
	if err != nil {
		lZap.Info("invalid request path or destination", zap.Error(err))
		http.Error(w, "Invalid request path or destination", http.StatusBadRequest)
		return
	}

	// Checks for user permissions relatively to this PATH.
	allowed := user.allowed(r, req)

	lZap.Debug("allowed & method & path", zap.Bool("allowed", allowed), zap.String("method", r.Method), zap.String("path", r.URL.Path))

	if !allowed {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if r.Method != "PUT" && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
	}

	if r.Method == "HEAD" {
		w = responseWriterNoBody{w}
	}

	// Excerpt from RFC4918, section 9.4:
	//
	// 		GET, when applied to a collection, may return the contents of an
	//		"index.html" resource, a human-readable view of the contents of
	//		the collection, or something else altogether.
	//
	//    Similarly, since the definition of HEAD is a GET without a response
	// 		message body, the semantics of HEAD are unmodified when applied to
	// 		collection resources.
	//
	// GET (or HEAD), when applied to collection, will return the same as PROPFIND method.
	if (r.Method == "GET" || r.Method == "HEAD") && req.srcDir {
		r.Method = "PROPFIND"

		if r.Header.Get("Depth") == "" {
			r.Header.Add("Depth", "1")
		}
	}

	info := &requestInfo{method: r.Method}
	r = r.WithContext(context.WithValue(r.Context(), requestInfoKey{}, info))

	switch r.Method {
	case "PUT", "DELETE", "PROPPATCH", "MKCOL", "COPY", "MOVE":
		// Partial updates are not supported, and must not be mistaken for
		// full ones (RFC 7231, section 4.3.4).
		if r.Method == "PUT" && r.Header.Get("Content-Range") != "" {
			http.Error(w, "Content-Range is not supported", http.StatusBadRequest)
			return
		}

		conditional := hasPreconditions(r)
		if conditional || r.Method == "PUT" {
			unlock := h.locks.lock(filepath.Join(user.Directory, filepath.FromSlash(req.path)))
			defer unlock()
		}

		current, err := user.raw.Stat(r.Context(), req.path)
		if err != nil {
			current = nil
		}

		if conditional && !checkPreconditions(r, current) {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}

		if r.Method == "PUT" {
			// Modification time sent by ownCloud compatible clients.
			if mtime, ok := parseTime(r.Header.Get("X-OC-Mtime")); ok {
				info.mtime = mtime
				info.onMtime = func() {
					w.Header().Set("X-OC-Mtime", "accepted")
				}
			}

			// Replacing a resource is not a creation.
			if current != nil {
				w = &responseWriterNoContent{ResponseWriter: w}
			}
		}
	}

	// Runs the WebDAV.
	user.ServeHTTP(w, r)
}

// allowed checks whether the user is allowed to execute the request. For
// requests that operate on entire trees (DELETE, COPY, MOVE), every affected
// resource is checked, as rules may grant different permissions to them.
func (u *handlerUser) allowed(r *http.Request, req *request) bool {
	ctx := r.Context()

	fileExists := func(filename string) bool {
		_, err := u.raw.Stat(ctx, filename)
		return !os.IsNotExist(err)
	}

	if info, err := u.raw.Stat(ctx, req.path); err == nil {
		req.srcDir = info.IsDir()
	} else if req.method == "MKCOL" {
		req.srcDir = true
	}

	copyOrMove := req.method == "COPY" || req.method == "MOVE"
	overwritesDir := false
	if copyOrMove {
		if info, err := u.raw.Stat(ctx, req.destination); err == nil {
			overwritesDir = info.IsDir()
		}
		req.dstDir = req.srcDir || overwritesDir
	}

	if !u.Allowed(req, fileExists) {
		return false
	}

	// Without rules, permissions are the same for the entire tree.
	if len(u.Rules) == 0 || (!copyOrMove && req.method != "DELETE") {
		return true
	}

	if req.srcDir && !(req.method == "COPY" && r.Header.Get("Depth") == "0") {
		ok := walkTree(ctx, u.raw, req.path, "", func(rel string, isDir bool) bool {
			sub := &request{method: req.method, path: path.Join(req.path, rel), srcDir: isDir}
			if copyOrMove {
				sub.destination = path.Join(req.destination, rel)
				sub.dstDir = isDir
			}
			return u.Allowed(sub, fileExists)
		})
		if !ok {
			return false
		}
	}

	// Overwriting a directory removes everything in it.
	if overwritesDir && r.Header.Get("Overwrite") != "F" {
		return walkTree(ctx, u.raw, req.destination, "", func(rel string, isDir bool) bool {
			sub := &request{method: "DELETE", path: path.Join(req.destination, rel), srcDir: isDir}
			return u.Allowed(sub, fileExists)
		})
	}

	return true
}

// getRequestLogger creates a zap.Logger using the request remote ip.
func getRequestLogger(r *http.Request, behindProxy bool) *zap.Logger {
	// Retrieve the real client IP address using the updated helper function
	remoteAddr := getRealRemoteIP(r, behindProxy)

	return zap.L().With(zap.String("remote_address", remoteAddr))
}

// getRealRemoteIP retrieves the client's actual IP address, considering reverse proxies.
func getRealRemoteIP(r *http.Request, behindProxy bool) string {
	if behindProxy {
		if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
			return ip
		}
	}
	return r.RemoteAddr
}

type responseWriterNoBody struct {
	http.ResponseWriter
}

func (w responseWriterNoBody) Write(data []byte) (int, error) {
	return len(data), nil
}

// responseWriterNoContent replaces the status 201 Created by 204 No Content.
type responseWriterNoContent struct {
	http.ResponseWriter
	replaced bool
}

func (w *responseWriterNoContent) WriteHeader(status int) {
	if status == http.StatusCreated {
		status = http.StatusNoContent
		w.replaced = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriterNoContent) Write(data []byte) (int, error) {
	if w.replaced {
		return len(data), nil
	}
	return w.ResponseWriter.Write(data)
}
