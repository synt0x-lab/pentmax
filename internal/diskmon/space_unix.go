//go:build unix

package diskmon

import "golang.org/x/sys/unix"

// space reads the size and the space available to unprivileged users of
// the file system holding path.
func space(path string) (Space, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return Space{}, err
	}
	bs := uint64(st.Bsize)                                                         //nolint:gosec // G115: block sizes are small and positive.
	return Space{Total: uint64(st.Blocks) * bs, Free: uint64(st.Bavail) * bs}, nil //nolint:unconvert // differs per platform.
}
