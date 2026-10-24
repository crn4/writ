//go:build windows

package osfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	f, err := CreatePrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(path, info); err != nil {
		t.Fatalf("a fresh private file: %v", err)
	}
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := fresh.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("the DACL is not protected: %v", err)
	}
	fd, _, err := fresh.DACL()
	if err != nil || fd == nil || fd.AceCount != 1 {
		t.Fatalf("want one ACE: %v", err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(fd, 0, &ace); err != nil {
		t.Fatal(err)
	}
	if !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user) || ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
		t.Fatal("the ACE is not the explicit ACE of the current user")
	}
	plain := filepath.Join(filepath.Dir(path), "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if pi, err := os.Stat(plain); err != nil || CheckPrivate(plain, pi) != nil {
		t.Fatalf("a file with the profile's inherited ACEs: %v", CheckPrivate(plain, pi))
	}
	if err := windows.SetNamedSecurityInfo(plain, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if pi, _ := os.Stat(plain); !errors.Is(CheckPrivate(plain, pi), ErrShared) {
		t.Fatal("a NULL DACL must be refused")
	}
	if _, err := CreatePrivate(path); !os.IsExist(err) {
		t.Fatalf("second create: %v", err)
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone)},
	}}, dacl)
	runtime.KeepAlive(everyone)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(path, info); !errors.Is(err, ErrShared) {
		t.Fatalf("readable by everyone: %v", err)
	}
}
