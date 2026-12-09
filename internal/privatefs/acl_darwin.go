//go:build cgo

package privatefs

/*
#include <errno.h>
#include <sys/acl.h>

static int remove_extended_acl(int fd) {
	acl_t inherited = acl_get_fd(fd);
	if (inherited == NULL) {
		return (errno == ENOENT || errno == ENOTSUP) ? 0 : errno;
	}
	acl_free(inherited);
	acl_t empty = acl_init(0);
	if (empty == NULL) {
		return errno;
	}
	int result = acl_set_fd(fd, empty);
	int error = result == 0 ? 0 : errno;
	acl_free(empty);
	return error;
}
*/
import "C"

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// macOS extended ACLs can grant rights independently of mode 0700. Remove
// inherited entries from the empty directory before introducing secret data.
func removeInheritedACL(parent *os.Root, name string) error {
	directory, err := parent.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer directory.Close()
	code := C.remove_extended_acl(C.int(directory.Fd()))
	if code == 0 {
		return nil
	}
	return &os.PathError{Op: "remove inherited ACL", Path: name, Err: syscall.Errno(code)}
}
