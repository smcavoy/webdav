package lib

import (
	"context"
	"mime"
	"os"
	"path"

	"golang.org/x/net/webdav"
)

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
	file, err := d.Dir.OpenFile(ctx, name, flag, perm)
	if err != nil || (!d.noSniff && d.visible == nil) {
		return file, err
	}

	return wrappedFile{
		File:    file,
		name:    path.Clean("/" + name),
		noSniff: d.noSniff,
		visible: d.visible,
	}, nil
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
	noSniff bool
	visible func(name string, isDir bool) bool
}

func (f wrappedFile) Stat() (os.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil || !f.noSniff {
		return info, err
	}

	return noSniffFileInfo{info}, nil
}

func (f wrappedFile) Readdir(count int) ([]os.FileInfo, error) {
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
