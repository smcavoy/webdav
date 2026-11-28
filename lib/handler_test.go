package lib

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/studio-b12/gowebdav"
)

func makeTestDirectory(t *testing.T, m map[string][]byte) string {
	dir := t.TempDir()

	for path, data := range m {
		filename := filepath.Join(dir, path)

		if data == nil {
			err := os.MkdirAll(filename, 0775)
			require.NoError(t, err)
		} else {
			err := os.MkdirAll(filepath.Dir(filename), 0775)
			require.NoError(t, err)

			err = os.WriteFile(filename, data, 0664)
			require.NoError(t, err)
		}
	}

	return dir
}

func makeTestServer(t *testing.T, yamlConfig string) *httptest.Server {
	cfg := writeAndParseConfig(t, yamlConfig, ".yml")
	require.NoError(t, cfg.Validate())

	handler, err := NewHandler(cfg)
	require.NoError(t, err)

	return httptest.NewServer(handler)
}

func TestServerDefaults(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt":     []byte("foo"),
		"sub/bar.txt": []byte("bar"),
	})

	srv := makeTestServer(t, "directory: "+dir)
	client := gowebdav.NewClient(srv.URL, "", "")

	// By default, reading permissions.
	files, err := client.ReadDir("/")
	require.NoError(t, err)
	require.Len(t, files, 2)

	data, err := client.Read("/foo.txt")
	require.NoError(t, err)
	require.EqualValues(t, []byte("foo"), data)

	files, err = client.ReadDir("/sub")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "bar.txt", files[0].Name())

	data, err = client.Read("/sub/bar.txt")
	require.NoError(t, err)
	require.EqualValues(t, []byte("bar"), data)

	// By default, no modification permissions.
	require.ErrorContains(t, client.Mkdir("/dir", 0666), "403")
	require.ErrorContains(t, client.MkdirAll("/dir/path", 0666), "403")
	require.ErrorContains(t, client.Remove("/foo.txt"), "403")
	require.ErrorContains(t, client.RemoveAll("/foo.txt"), "403")
	require.ErrorContains(t, client.Rename("/foo.txt", "/file2.txt", false), "403")
	require.ErrorContains(t, client.Copy("/foo.txt", "/file2.txt", false), "403")
	require.ErrorContains(t, client.Write("/foo.txt", []byte("hello world 2"), 0666), "403")
}

func TestServerListingCharacters(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"富/foo.txt": []byte("foo"),
		"你好.txt":    []byte("bar"),
		"z*.txt":    []byte("zbar"),
		"foo.txt":   []byte("foo"),
		"🌹.txt":     []byte("foo"),
	})

	srv := makeTestServer(t, "directory: "+dir)
	client := gowebdav.NewClient(srv.URL, "", "")

	// By default, reading permissions.
	files, err := client.ReadDir("/")
	require.NoError(t, err)
	require.Len(t, files, 5)

	names := []string{
		files[0].Name(),
		files[1].Name(),
		files[2].Name(),
		files[3].Name(),
		files[4].Name(),
	}
	sort.Strings(names)

	require.Equal(t, []string{
		"foo.txt",
		"z*.txt",
		"你好.txt",
		"富",
		"🌹.txt",
	}, names)

	data, err := client.Read("/z*.txt")
	require.NoError(t, err)
	require.EqualValues(t, []byte("zbar"), data)
}

func TestServerAuthentication(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt":     []byte("foo"),
		"sub/bar.txt": []byte("bar"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: CRUD

users:
  - username: basic
    password: basic
  - username: bcrypt
    password: "{bcrypt}$2a$12$222dfz8Nweoyvy8OwI8.me9nfaRfuz8lqGkiiYSMH1lLMHO26qWom"
`, dir))

	t.Run("Basic Auth (Plaintext)", func(t *testing.T) {
		t.Parallel()

		client := gowebdav.NewClient(srv.URL, "basic", "basic")

		files, err := client.ReadDir("/")
		require.NoError(t, err)
		require.Len(t, files, 2)
	})

	t.Run("Basic Auth (BCrypt)", func(t *testing.T) {
		t.Parallel()
		client := gowebdav.NewClient(srv.URL, "bcrypt", "bcrypt")

		files, err := client.ReadDir("/")
		require.NoError(t, err)
		require.Len(t, files, 2)
	})

	t.Run("Unauthorized (No Credentials)", func(t *testing.T) {
		t.Parallel()
		client := gowebdav.NewClient(srv.URL, "", "")
		_, err := client.ReadDir("/")
		require.ErrorContains(t, err, "401")
	})

	t.Run("Unauthorized (Wrong User)", func(t *testing.T) {
		t.Parallel()
		client := gowebdav.NewClient(srv.URL, "wrong", "basic")
		_, err := client.ReadDir("/")
		require.ErrorContains(t, err, "401")
	})

	t.Run("Unauthorized (Wrong Password)", func(t *testing.T) {
		t.Parallel()
		client := gowebdav.NewClient(srv.URL, "basic", "wrong")
		_, err := client.ReadDir("/")
		require.ErrorContains(t, err, "401")
	})
}

func TestServerAuthenticationNoPassword(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt":     []byte("foo"),
		"sub/bar.txt": []byte("bar"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
noPassword: true
permissions: CRUD

users:
  - username: basic
`, dir))

	t.Run("Basic Auth", func(t *testing.T) {
		t.Parallel()

		client := gowebdav.NewClient(srv.URL, "basic", "")
		files, err := client.ReadDir("/")
		require.NoError(t, err)
		require.Len(t, files, 2)
	})

	t.Run("Unauthorized Wrong User", func(t *testing.T) {
		t.Parallel()
		client := gowebdav.NewClient(srv.URL, "wrong", "")
		_, err := client.ReadDir("/")
		require.ErrorContains(t, err, "401")
	})
}

func TestServerRulesRestrictive(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt":   []byte("foo"),
		"bar.js":    []byte("foo js"),
		"a/foo.js":  []byte("foo js"),
		"a/foo.txt": []byte("foo txt"),
		"b/foo.txt": []byte("foo b"),
		"c/a.txt":   []byte("b"),
		"c/b.txt":   []byte("b"),
		"c/c.txt":   []byte("b"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: CRUD

users:
  - username: basic
    password: basic
    rules:
    - regex: "^.+.js$"
      permissions: R
    - path: "/b/"
      permissions: R
    - path: "/a/foo.txt"
      permissions: none
    - path: "/c/"
      permissions: none
`, dir))

	client := gowebdav.NewClient(srv.URL, "basic", "basic")

	files, err := client.ReadDir("/")
	require.NoError(t, err)
	require.Len(t, files, 4) // the forbidden directory "c" is not listed

	err = client.Write("/foo.txt", []byte("new"), 0666)
	require.NoError(t, err)

	err = client.Write("/new.txt", []byte("new"), 0666)
	require.NoError(t, err)

	err = client.Copy("/bar.js", "/b/bar.js", false)
	require.ErrorContains(t, err, "403")

	err = client.Copy("/bar.js", "/bar.jsx", false)
	require.NoError(t, err)

	err = client.Copy("/b/foo.txt", "/foo1.txt", false)
	require.NoError(t, err)

	err = client.Rename("/b/foo.txt", "/foo2.txt", false)
	require.ErrorContains(t, err, "403")

	_, err = client.Read("/a/foo.txt")
	require.ErrorContains(t, err, "403")

	err = client.Write("/a/foo.js", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")

	err = client.Write("/b/foo.txt", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")

	_, err = client.ReadDir("/c")
	require.ErrorContains(t, err, "403")

	_, err = client.Read("/c/a.txt")
	require.ErrorContains(t, err, "403")

	err = client.Write("/c/b.txt", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")
}

func TestServerRulesAdditive(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt":   []byte("foo"),
		"bar.js":    []byte("foo js"),
		"a/foo.js":  []byte("foo js"),
		"a/foo.txt": []byte("foo txt"),
		"b/foo.txt": []byte("foo b"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: none

users:
  - username: basic
    password: basic
    rules:
    - regex: "^.+.js$"
      permissions: R
    - path: "/a/foo.txt"
      permissions: CRU
    - path: "/b/"
      permissions: D
`, dir))

	client := gowebdav.NewClient(srv.URL, "basic", "basic")

	_, err := client.ReadDir("/")
	require.ErrorContains(t, err, "403")

	err = client.Write("/foo.txt", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")

	err = client.Write("/new.txt", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")

	err = client.Copy("/bar.js", "/a/foo.txt", true)
	require.NoError(t, err)

	err = client.Remove("/b/foo.txt")
	require.NoError(t, err)
}

func TestServerRulesPrefix(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt":   []byte("foo"),
		"bar.js":    []byte("foo js"),
		"a/foo.js":  []byte("foo js"),
		"a/foo.txt": []byte("foo txt"),
		"b/foo.txt": []byte("foo b"),
		"c/a.txt":   []byte("b"),
		"c/b.txt":   []byte("b"),
		"c/c.txt":   []byte("b"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: CRUD
prefix: /prefix

users:
  - username: basic
    password: basic
    rules:
    - regex: "^.+.js$"
      permissions: R
    - path: "/b/"
      permissions: R
    - path: "/a/foo.txt"
      permissions: none
    - path: "/c/"
      permissions: none
`, dir))

	client := gowebdav.NewClient(srv.URL, "basic", "basic")

	files, err := client.ReadDir("/prefix")
	require.NoError(t, err)
	require.Len(t, files, 4) // the forbidden directory "c" is not listed

	err = client.Write("/prefix/foo.txt", []byte("new"), 0666)
	require.NoError(t, err)

	err = client.Write("/prefix/new.txt", []byte("new"), 0666)
	require.NoError(t, err)

	err = client.Copy("/prefix/bar.js", "/prefix/b/bar.js", false)
	require.ErrorContains(t, err, "403")

	err = client.Copy("/prefix/bar.js", "/prefix/bar.jsx", false)
	require.NoError(t, err)

	err = client.Copy("/prefix/b/foo.txt", "/prefix/foo1.txt", false)
	require.NoError(t, err)

	err = client.Rename("/prefix/b/foo.txt", "/prefix/foo2.txt", false)
	require.ErrorContains(t, err, "403")

	_, err = client.Read("/prefix/a/foo.txt")
	require.ErrorContains(t, err, "403")

	err = client.Write("/prefix/a/foo.js", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")

	err = client.Write("/prefix/b/foo.txt", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")

	_, err = client.ReadDir("/prefix/c")
	require.ErrorContains(t, err, "403")

	_, err = client.Read("/prefix/c/a.txt")
	require.ErrorContains(t, err, "403")

	err = client.Write("/prefix/c/b.txt", []byte("new"), 0666)
	require.ErrorContains(t, err, "403")
}

func TestServerPermissions(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt":   []byte("foo"),
		"a/foo.txt": []byte("foo a"),
		"b/foo.txt": []byte("foo b"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: CR

users:
  - username: a
    password: a
    directory: %s/a
  - username: b
    password: b
    directory: %s/b
    permissions: R
`, dir, dir, dir))

	t.Run("User A", func(t *testing.T) {
		t.Parallel()

		client := gowebdav.NewClient(srv.URL, "a", "a")

		files, err := client.ReadDir("/")
		require.NoError(t, err)
		require.Len(t, files, 1)

		data, err := client.Read("/foo.txt")
		require.NoError(t, err)
		require.EqualValues(t, []byte("foo a"), data)

		err = client.Copy("/foo.txt", "/copy.txt", false)
		require.NoError(t, err)

		err = client.Copy("/foo.txt", "/copy.txt", true)
		require.ErrorContains(t, err, "403")

		err = client.Rename("/foo.txt", "/copy.txt", true)
		require.ErrorContains(t, err, "403")

		data, err = client.Read("/copy.txt")
		require.NoError(t, err)
		require.EqualValues(t, []byte("foo a"), data)
	})

	t.Run("User B", func(t *testing.T) {
		t.Parallel()

		client := gowebdav.NewClient(srv.URL, "b", "b")

		files, err := client.ReadDir("/")
		require.NoError(t, err)
		require.Len(t, files, 1)

		data, err := client.Read("/foo.txt")
		require.NoError(t, err)
		require.EqualValues(t, []byte("foo b"), data)

		err = client.Copy("/foo.txt", "/copy.txt", false)
		require.ErrorContains(t, err, "403")
	})
}

func doRequest(t *testing.T, method, url string, headers map[string]string) int {
	req, err := http.NewRequest(method, url, strings.NewReader(""))
	require.NoError(t, err)
	req.SetBasicAuth("basic", "basic")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = res.Body.Close()
	return res.StatusCode
}

func TestServerRulesCannotBeBypassed(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"pub/foo.txt":      []byte("foo"),
		"a/secret.txt":     []byte("secret"),
		"a/b/ro.txt":       []byte("ro"),
		"priv/secret.txt":  []byte("secret"),
		"other/priv/x.txt": []byte("x"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: CRUD

users:
  - username: basic
    password: basic
    rules:
    - path: "/a/b/"
      permissions: R
    - path: "/a/secret.txt"
      permissions: none
    - path: "/priv/"
      permissions: none
`, dir))

	exists := func(name string) {
		_, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err, name)
	}

	// Path traversal and duplicate slashes.
	require.Equal(t, 403, doRequest(t, "GET", srv.URL+"/pub/../priv/secret.txt", nil))
	require.Equal(t, 403, doRequest(t, "GET", srv.URL+"//priv/secret.txt", nil))
	require.Equal(t, 403, doRequest(t, "GET", srv.URL+"/pub/..//a/./secret.txt", nil))

	// Directory with and without trailing slash.
	require.Equal(t, 403, doRequest(t, "PROPFIND", srv.URL+"/priv", nil))
	require.Equal(t, 403, doRequest(t, "DELETE", srv.URL+"/priv", nil))
	require.Equal(t, 403, doRequest(t, "DELETE", srv.URL+"/a/b", nil))
	exists("priv/secret.txt")
	exists("a/b/ro.txt")

	// Operations on parents of protected resources.
	require.Equal(t, 403, doRequest(t, "DELETE", srv.URL+"/a/", nil))
	require.Equal(t, 403, doRequest(t, "COPY", srv.URL+"/a/", map[string]string{"Destination": srv.URL + "/a2/"}))
	require.Equal(t, 403, doRequest(t, "MOVE", srv.URL+"/a/", map[string]string{"Destination": srv.URL + "/a2/"}))
	require.Equal(t, 403, doRequest(t, "MOVE", srv.URL+"/other/priv", map[string]string{"Destination": srv.URL + "/priv"}))
	require.Equal(t, 403, doRequest(t, "COPY", srv.URL+"/pub/", map[string]string{"Destination": srv.URL + "/a/"}))
	require.Equal(t, 403, doRequest(t, "COPY", srv.URL+"/pub/", map[string]string{"Destination": srv.URL + "/pub/../priv/x/"}))
	exists("a/secret.txt")
	exists("a/b/ro.txt")
	exists("priv/secret.txt")
	_, err := os.Stat(filepath.Join(dir, "a2"))
	require.True(t, os.IsNotExist(err))

	// Unprotected trees still work.
	require.Equal(t, 201, doRequest(t, "COPY", srv.URL+"/pub/", map[string]string{"Destination": srv.URL + "/pub2/"}))
	require.Equal(t, 204, doRequest(t, "DELETE", srv.URL+"/pub2/", nil))

	// Protected entries are not listed.
	client := gowebdav.NewClient(srv.URL, "basic", "basic")
	files, err := client.ReadDir("/a")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "b", files[0].Name())
}

func TestServerLockPermissions(t *testing.T) {
	t.Parallel()

	dir := makeTestDirectory(t, map[string][]byte{
		"foo.txt": []byte("foo"),
	})

	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: R

users:
  - username: basic
    password: basic
`, dir))

	// Read-only users can neither create files through LOCK nor lock others out.
	require.Equal(t, 403, doRequest(t, "LOCK", srv.URL+"/new.txt", nil))
	require.Equal(t, 403, doRequest(t, "LOCK", srv.URL+"/foo.txt", nil))
	_, err := os.Stat(filepath.Join(dir, "new.txt"))
	require.True(t, os.IsNotExist(err))
}

func doRequestBody(t *testing.T, method, url, body string, headers map[string]string) (*http.Response, string) {
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)
	req.SetBasicAuth("basic", "basic")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	data, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	_ = res.Body.Close()
	return res, string(data)
}

func makeWritableTestServer(t *testing.T, files map[string][]byte) (string, *httptest.Server) {
	dir := makeTestDirectory(t, files)
	srv := makeTestServer(t, fmt.Sprintf(`
directory: %s
permissions: CRUD

users:
  - username: basic
    password: basic
`, dir))
	return dir, srv
}

func TestServerModificationTime(t *testing.T) {
	t.Parallel()

	dir, srv := makeWritableTestServer(t, map[string][]byte{
		"foo.txt": []byte("foo"),
		"sub":     nil,
	})

	mtime := func(name string) int64 {
		info, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		return info.ModTime().Unix()
	}

	// On upload, with the ownCloud header.
	res, _ := doRequestBody(t, "PUT", srv.URL+"/new.txt", "new", map[string]string{"X-OC-Mtime": "1500000000"})
	require.Equal(t, 201, res.StatusCode)
	require.Equal(t, "accepted", res.Header.Get("X-OC-Mtime"))
	require.EqualValues(t, 1500000000, mtime("new.txt"))

	// The entity tag matches the final state of the file.
	head, _ := doRequestBody(t, "HEAD", srv.URL+"/new.txt", "", nil)
	require.Equal(t, res.Header.Get("ETag"), head.Header.Get("ETag"))

	proppatch := func(prop string) string {
		return `<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop>` + prop + `</D:prop></D:set></D:propertyupdate>`
	}

	// With PROPPATCH, as a Unix timestamp.
	res, body := doRequestBody(t, "PROPPATCH", srv.URL+"/foo.txt", proppatch(`<D:lastmodified>1400000000</D:lastmodified>`), nil)
	require.Equal(t, 207, res.StatusCode)
	require.Contains(t, body, "200 OK")
	require.EqualValues(t, 1400000000, mtime("foo.txt"))

	// On directories, too.
	res, body = doRequestBody(t, "PROPPATCH", srv.URL+"/sub/", proppatch(`<D:lastmodified>1300000000</D:lastmodified>`), nil)
	require.Equal(t, 207, res.StatusCode)
	require.Contains(t, body, "200 OK")
	require.EqualValues(t, 1300000000, mtime("sub"))

	// With the properties of the Windows client.
	res, body = doRequestBody(t, "PROPPATCH", srv.URL+"/foo.txt", proppatch(
		`<Z:Win32CreationTime>Mon, 01 Jan 2001 00:00:00 GMT</Z:Win32CreationTime>`+
			`<Z:Win32LastAccessTime>Mon, 01 Jan 2001 00:00:00 GMT</Z:Win32LastAccessTime>`+
			`<Z:Win32LastModifiedTime>Mon, 01 Jan 2001 00:00:00 GMT</Z:Win32LastModifiedTime>`+
			`<Z:Win32FileAttributes>00000020</Z:Win32FileAttributes>`), nil)
	require.Equal(t, 207, res.StatusCode)
	require.Contains(t, body, "200 OK")
	require.EqualValues(t, 978307200, mtime("foo.txt"))

	// Unknown properties are rejected, and nothing is changed.
	res, body = doRequestBody(t, "PROPPATCH", srv.URL+"/foo.txt", proppatch(
		`<D:lastmodified>1200000000</D:lastmodified><Z:other>x</Z:other>`), nil)
	require.Equal(t, 207, res.StatusCode)
	require.Contains(t, body, "403 Forbidden")
	require.Contains(t, body, "424 Failed Dependency")
	require.NotContains(t, body, "200 OK")
	require.EqualValues(t, 978307200, mtime("foo.txt"))

	// The new modification time is visible to clients.
	client := gowebdav.NewClient(srv.URL, "basic", "basic")
	info, err := client.Stat("/foo.txt")
	require.NoError(t, err)
	require.EqualValues(t, 978307200, info.ModTime().Unix())
}

func TestServerPreconditions(t *testing.T) {
	t.Parallel()

	dir, srv := makeWritableTestServer(t, map[string][]byte{
		"foo.txt": []byte("foo"),
	})

	content := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return string(data)
	}

	put := func(name, body string, headers map[string]string) *http.Response {
		res, _ := doRequestBody(t, "PUT", srv.URL+name, body, headers)
		return res
	}

	head, _ := doRequestBody(t, "HEAD", srv.URL+"/foo.txt", "", nil)
	etag := head.Header.Get("ETag")
	require.NotEmpty(t, etag)

	// Create only if it does not exist.
	require.Equal(t, 412, put("/foo.txt", "a", map[string]string{"If-None-Match": "*"}).StatusCode)
	require.Equal(t, 201, put("/bar.txt", "a", map[string]string{"If-None-Match": "*"}).StatusCode)
	require.Equal(t, 412, put("/bar.txt", "b", map[string]string{"If-None-Match": "*"}).StatusCode)
	require.Equal(t, "a", content("bar.txt"))

	// Update only if it exists, and has not changed.
	require.Equal(t, 412, put("/missing.txt", "a", map[string]string{"If-Match": "*"}).StatusCode)
	require.Equal(t, 412, put("/foo.txt", "a", map[string]string{"If-Match": `"other"`}).StatusCode)
	require.Equal(t, 412, put("/foo.txt", "a", map[string]string{"If-Match": "W/" + etag}).StatusCode)
	require.Equal(t, "foo", content("foo.txt"))

	res := put("/foo.txt", "changed", map[string]string{"If-Match": `"other", ` + etag})
	require.Equal(t, 204, res.StatusCode)
	require.Equal(t, "changed", content("foo.txt"))
	newETag := res.Header.Get("ETag")
	require.NotEqual(t, etag, newETag)

	// The old entity tag is now stale.
	require.Equal(t, 412, put("/foo.txt", "again", map[string]string{"If-Match": etag}).StatusCode)
	require.Equal(t, 412, put("/foo.txt", "again", map[string]string{"If-None-Match": newETag}).StatusCode)
	require.Equal(t, 204, put("/foo.txt", "again", map[string]string{"If-None-Match": etag}).StatusCode)

	// Modification date.
	require.Equal(t, 412, put("/foo.txt", "x", map[string]string{"If-Unmodified-Since": "Mon, 01 Jan 2001 00:00:00 GMT"}).StatusCode)
	require.Equal(t, 204, put("/foo.txt", "x", map[string]string{"If-Unmodified-Since": "Fri, 01 Jan 2100 00:00:00 GMT"}).StatusCode)

	// Other methods.
	require.Equal(t, 412, doRequest(t, "DELETE", srv.URL+"/foo.txt", map[string]string{"If-Match": etag}))
	require.Equal(t, "x", content("foo.txt"))
	require.Equal(t, 204, doRequest(t, "DELETE", srv.URL+"/foo.txt", map[string]string{"If-Match": "*"}))

	// Partial updates are refused.
	require.Equal(t, 400, put("/bar.txt", "zz", map[string]string{"Content-Range": "bytes 0-1/5"}).StatusCode)
	require.Equal(t, "a", content("bar.txt"))

	// Only one of many concurrent conditional updates succeeds.
	head, _ = doRequestBody(t, "HEAD", srv.URL+"/bar.txt", "", nil)
	etag = head.Header.Get("ETag")

	var (
		wg      sync.WaitGroup
		success atomic.Int32
	)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("PUT", srv.URL+"/bar.txt", strings.NewReader(fmt.Sprintf("writer %d", i)))
			req.SetBasicAuth("basic", "basic")
			req.Header.Set("If-Match", etag)
			res, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = res.Body.Close()
				if res.StatusCode == 204 {
					success.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, success.Load())
}

func TestServerQuota(t *testing.T) {
	t.Parallel()

	_, srv := makeWritableTestServer(t, map[string][]byte{
		"foo.txt": []byte("foo"),
	})

	propfind := `<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop><D:quota-available-bytes/><D:quota-used-bytes/></D:prop></D:propfind>`

	if _, _, ok := diskUsage("."); !ok {
		t.Skip("disk usage is not supported on this platform")
	}

	res, body := doRequestBody(t, "PROPFIND", srv.URL+"/", propfind, map[string]string{"Depth": "0"})
	require.Equal(t, 207, res.StatusCode)
	require.Regexp(t, `<D:quota-available-bytes>\d+</D:quota-available-bytes>`, body)
	require.Regexp(t, `<D:quota-used-bytes>\d+</D:quota-used-bytes>`, body)
	require.NotContains(t, body, "404 Not Found")

	// Only collections have a quota.
	res, body = doRequestBody(t, "PROPFIND", srv.URL+"/foo.txt", propfind, map[string]string{"Depth": "0"})
	require.Equal(t, 207, res.StatusCode)
	require.Contains(t, body, "404 Not Found")
	require.NotRegexp(t, `<D:quota-available-bytes>\d+`, body)
}
