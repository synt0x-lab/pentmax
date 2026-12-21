//go:build windows

package diskmon

import "golang.org/x/sys/windows"

// space reads the size and the space available to the caller of the
// volume holding path (development on Windows; production runs on Linux).
func space(path string) (Space, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Space{}, err
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return Space{}, err
	}
	return Space{Total: total, Free: avail}, nil
}
