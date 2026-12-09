//go:build cgo

package privatefs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTempDirClearsInheritedACL(t *testing.T) {
	parent := t.TempDir()
	output, err := exec.Command("/bin/chmod", "+a", "everyone allow list,search,file_inherit,directory_inherit", parent).CombinedOutput()
	if err != nil {
		t.Skipf("test volume does not support the inherited ACL fixture: %v: %s", err, output)
	}
	control := filepath.Join(parent, "control")
	if err := os.Mkdir(control, 0o700); err != nil {
		t.Fatal(err)
	}
	checkACL := func(path string) bool {
		t.Helper()
		output, err := exec.Command("/bin/ls", "-lde", path).CombinedOutput()
		if err != nil {
			t.Fatalf("inspect directory ACL: %v: %s", err, output)
		}
		return strings.Contains(string(output), "everyone")
	}
	if !checkACL(control) {
		t.Fatal("fixture directory did not inherit the ACL")
	}
	dir, err := TempDir(parent, "private-")
	if err != nil {
		t.Fatal(err)
	}
	if checkACL(dir) {
		t.Fatal("private directory retained an inherited ACL")
	}
}
