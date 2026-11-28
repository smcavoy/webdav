package lib

import (
	"encoding/xml"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/webdav"
)

var _ webdav.DeadPropsHolder = &wrappedFile{}

const nsMicrosoft = "urn:schemas-microsoft-com:"

var (
	// Property used by ownCloud, Nextcloud, rclone and Cyberduck to set the
	// modification time.
	propLastModified = xml.Name{Space: "DAV:", Local: "lastmodified"}

	// Properties used by the Windows WebDAV client.
	propWin32LastModified = xml.Name{Space: nsMicrosoft, Local: "Win32LastModifiedTime"}
	propWin32LastAccess   = xml.Name{Space: nsMicrosoft, Local: "Win32LastAccessTime"}
	propWin32Creation     = xml.Name{Space: nsMicrosoft, Local: "Win32CreationTime"}
	propWin32Attributes   = xml.Name{Space: nsMicrosoft, Local: "Win32FileAttributes"}

	// Quota properties, as per RFC 4331.
	propQuotaAvailable = xml.Name{Space: "DAV:", Local: "quota-available-bytes"}
	propQuotaUsed      = xml.Name{Space: "DAV:", Local: "quota-used-bytes"}
)

// parseTime parses a time given by a client, either as a Unix timestamp in
// seconds, an HTTP date or an RFC 3339 date.
func parseTime(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}

	if secs, err := strconv.ParseInt(value, 10, 64); err == nil {
		return time.Unix(secs, 0), true
	}

	if secs, err := strconv.ParseFloat(value, 64); err == nil && secs > -1e12 && secs < 1e12 {
		whole := int64(secs)
		return time.Unix(whole, int64((secs-float64(whole))*1e9)), true
	}

	if t, err := http.ParseTime(value); err == nil {
		return t, true
	}

	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, true
	}

	return time.Time{}, false
}

// DeadProps returns the quota properties of directories. They are computed on
// the fly, and only when listing properties, so that they are never copied.
func (f *wrappedFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	props := map[xml.Name]webdav.Property{}
	if f.method != "PROPFIND" {
		return props, nil
	}

	name, ok := f.realPath()
	if !ok {
		return props, nil
	}

	info, err := f.File.Stat()
	if err != nil || !info.IsDir() {
		return props, nil
	}

	available, used, ok := diskUsage(name)
	if !ok {
		return props, nil
	}

	props[propQuotaAvailable] = webdav.Property{
		XMLName:  propQuotaAvailable,
		InnerXML: []byte(strconv.FormatUint(available, 10)),
	}
	props[propQuotaUsed] = webdav.Property{
		XMLName:  propQuotaUsed,
		InnerXML: []byte(strconv.FormatUint(used, 10)),
	}
	return props, nil
}

// Patch implements PROPPATCH for the properties that map to file times. All
// other properties are rejected, in which case nothing is changed.
func (f *wrappedFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	var (
		atime, mtime time.Time
		names        []xml.Name
		forbidden    = map[xml.Name]bool{}
	)

	for _, patch := range patches {
		for _, prop := range patch.Props {
			names = append(names, prop.XMLName)

			ok := !patch.Remove
			if ok {
				switch prop.XMLName {
				case propLastModified, propWin32LastModified:
					mtime, ok = parseTime(string(prop.InnerXML))
				case propWin32LastAccess:
					atime, ok = parseTime(string(prop.InnerXML))
				case propWin32Creation, propWin32Attributes:
					// Accepted without effect: the Windows client sets them
					// together with the times, and fails entirely otherwise.
				default:
					ok = false
				}
			}

			if !ok {
				forbidden[prop.XMLName] = true
			}
		}
	}

	if len(forbidden) > 0 {
		failed := webdav.Propstat{Status: http.StatusForbidden}
		skipped := webdav.Propstat{Status: http.StatusFailedDependency}
		for _, name := range names {
			if forbidden[name] {
				failed.Props = append(failed.Props, webdav.Property{XMLName: name})
			} else {
				skipped.Props = append(skipped.Props, webdav.Property{XMLName: name})
			}
		}

		if len(skipped.Props) == 0 {
			return []webdav.Propstat{failed}, nil
		}
		return []webdav.Propstat{failed, skipped}, nil
	}

	if !atime.IsZero() || !mtime.IsZero() {
		name, ok := f.realPath()
		if !ok {
			return nil, os.ErrInvalid
		}

		// Zero times are left unchanged.
		if err := os.Chtimes(name, atime, mtime); err != nil {
			return nil, err
		}
	}

	done := webdav.Propstat{Status: http.StatusOK}
	for _, name := range names {
		done.Props = append(done.Props, webdav.Property{XMLName: name})
	}
	return []webdav.Propstat{done}, nil
}
