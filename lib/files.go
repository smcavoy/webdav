package lib

import (
	"context"
	"io"
	"mime"
	"os"
	"path"
	"time"

	"golang.org/x/net/webdav"
)

type requestInfoKey struct{}

// requestInfo carries details of the HTTP request down to the file system.
type requestInfo struct {
	method string
	// mtime is the modification time requested by the client for the file
	// being uploaded, if any. onMtime is called once it has been applied.
	mtime   time.Time
	onMtime func()
}

func getRequestInfo(ctx context.Context) *requestInfo {
	info, _ := ctx.Value(requestInfoKey{}).(*requestInfo)
	return info
}

// Dir wraps a [webdav.Dir], optionally disabling content sniffing and hiding
// directory entries that the user is not allowed to read.
type Dir struct {
	webdav.Dir
	noSniff bool
	// visible reports whether the given entry may be listed. If nil, all
	// entries are listed.
	visible func(name string, isDir bool) bool
}

func (d Dir) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	info, err := d.Dir.Stat(ctx, name)
	if err != nil || !d.noSniff {
		return info, err
	}

	return noSniffFileInfo{info}, nil
}

func (d Dir) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	info := getRequestInfo(ctx)

	file, err := d.Dir.OpenFile(ctx, name, flag, perm)
	if err != nil && info != nil && info.method == "PROPPATCH" && flag == os.O_RDWR {
		// Directories cannot be opened for writing, but their properties
		// can still be changed.
		file, err = d.Dir.OpenFile(ctx, name, os.O_RDONLY, perm)
	}
	if err != nil {
		return nil, err
	}

	// Serve the plain file when reading its contents, which lets net/http use
	// sendfile.
	if !d.noSniff && d.visible == nil && info != nil {
		switch info.method {
		case "GET", "HEAD", "POST":
			return file, nil
		}
	}

	wf := &wrappedFile{
		File:    file,
		name:    path.Clean("/" + name),
		noSniff: d.noSniff,
		visible: d.visible,
	}

	if info != nil {
		wf.method = info.method
		if info.method == "PUT" && flag&os.O_TRUNC != 0 && !info.mtime.IsZero() {
			wf.mtime = info.mtime
			wf.onMtime = info.onMtime
		}
	}

	return wf, nil
}

type noSniffFileInfo struct {
	os.FileInfo
}

func (w noSniffFileInfo) ContentType(ctx context.Context) (contentType string, err error) {
	if mimeType := mime.TypeByExtension(path.Ext(w.Name())); mimeType != "" {
		// We can figure out the mime from the extension.
		return mimeType, nil
	} else {
		// We can't figure out the mime type without sniffing, call it an octet stream.
		return "application/octet-stream", nil
	}
}

type wrappedFile struct {
	webdav.File
	name    string
	method  string
	noSniff bool
	visible func(name string, isDir bool) bool
	// mtime is applied to the file once its contents have been written.
	mtime   time.Time
	onMtime func()
}

// realPath returns the path of the file in the operating system.
func (f *wrappedFile) realPath() (string, bool) {
	if n, ok := f.File.(interface{ Name() string }); ok {
		return n.Name(), true
	}
	return "", false
}

// applyMtime sets the modification time requested by the client. It is called
// when the file is stat'ed or closed, both of which happen after writing.
func (f *wrappedFile) applyMtime() {
	if f.mtime.IsZero() {
		return
	}

	mtime := f.mtime
	f.mtime = time.Time{}

	if name, ok := f.realPath(); ok && os.Chtimes(name, mtime, mtime) == nil && f.onMtime != nil {
		f.onMtime()
	}
}

func (f *wrappedFile) Stat() (os.FileInfo, error) {
	f.applyMtime()

	info, err := f.File.Stat()
	if err != nil || !f.noSniff {
		return info, err
	}

	return noSniffFileInfo{info}, nil
}

func (f *wrappedFile) Close() error {
	f.applyMtime()
	return f.File.Close()
}

// ReadFrom keeps the optimized copy of [os.File] available for uploads.
func (f *wrappedFile) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := f.File.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{f.File}, r)
}

func (f *wrappedFile) Readdir(count int) ([]os.FileInfo, error) {
	fis, err := f.File.Readdir(count)
	if err != nil {
		return nil, err
	}

	out := fis[:0]
	for _, fi := range fis {
		if f.visible != nil && !f.visible(path.Join(f.name, fi.Name()), fi.IsDir()) {
			continue
		}
		if f.noSniff {
			fi = noSniffFileInfo{fi}
		}
		out = append(out, fi)
	}
	return out, nil
}

// walkTree calls fn for every descendant of the directory root, with its path
// relative to root. It stops and returns false as soon as fn returns false, or
// if the tree cannot be fully read. Symbolic links are not followed.
func walkTree(ctx context.Context, fs webdav.FileSystem, root, rel string, fn func(rel string, isDir bool) bool) bool {
	if ctx.Err() != nil {
		return false
	}

	f, err := fs.OpenFile(ctx, path.Join(root, rel), os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	infos, err := f.Readdir(-1)
	_ = f.Close()
	if err != nil {
		return false
	}

	for _, info := range infos {
		childRel := path.Join(rel, info.Name())
		if !fn(childRel, info.IsDir()) {
			return false
		}
		if info.IsDir() && !walkTree(ctx, fs, root, childRel, fn) {
			return false
		}
	}

	return true
}
