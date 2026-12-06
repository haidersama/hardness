package actions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPasswdCheck_UIDZeroOnlyRoot(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "passwd")

	// Valid: only root has UID 0; r has UID 1 GID 0; ro has UID 5 GID 0; NIS '+' line ignored.
	os.WriteFile(p, []byte(strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"r:x:1:0::/:/bin/sh",
		"ro:x:5:0::/:/bin/sh",
		"+::::::",
	}, "\n")+"\n"), 0644)

	res := passwdCheckDetect(Params{"path": p, "check": "uid0_only_root"})
	if res.Status != StatusPass {
		t.Fatalf("expected PASS, got %+v", res)
	}

	// Extra account with UID 0 -> FAIL.
	os.WriteFile(p, []byte("root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n"), 0644)
	res = passwdCheckDetect(Params{"path": p, "check": "uid0_only_root"})
	if res.Status != StatusFail || !strings.Contains(res.Detail, "toor") {
		t.Fatalf("expected FAIL listing toor, got %+v", res)
	}

	// Extra account adm with UID 00 (integer 0) and GID 4 -> FAIL.
	os.WriteFile(p, []byte("root:x:0:0:root:/root:/bin/bash\nadm:x:00:4:adm:/var/adm:/sbin/nologin\n"), 0644)
	res = passwdCheckDetect(Params{"path": p, "check": "uid0_only_root"})
	if res.Status != StatusFail || !strings.Contains(res.Detail, "adm") {
		t.Fatalf("expected FAIL listing adm, got %+v", res)
	}

	// Line with fewer than 7 fields gives warning in Detail, not failure.
	os.WriteFile(p, []byte("root:x:0:0:root:/root:/bin/bash\nshortline:x:100\n"), 0644)
	res = passwdCheckDetect(Params{"path": p, "check": "uid0_only_root"})
	if res.Status != StatusPass || !strings.Contains(strings.ToLower(res.Detail), "warning") {
		t.Fatalf("expected PASS with warning in Detail, got %+v", res)
	}
}
