//go:build windows

package keystore

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	winCredTypeGeneric         = 1
	winCredPersistLocalMachine = 2

	winErrorNotFound           syscall.Errno = 1168
	winErrorNoSuchLogonSession syscall.Errno = 1312
)

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type windowsCredentialStore struct{}

// Default returns the Windows Credential Manager secret store.
func Default() Store {
	return &windowsCredentialStore{}
}

func (s *windowsCredentialStore) Name() string { return "Windows Credential Manager" }

// Set writes a generic credential using the same target naming and UTF-16LE
// blob encoding as Python's WinVaultKeyring so pip and uv can read PyPI
// credentials directly from Windows Credential Manager.
func (s *windowsCredentialStore) Set(service, account, secret string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	if err := validateSecret(secret); err != nil {
		return err
	}
	existingUser, existingSecret, err := s.readTarget(service)
	if err == nil && existingUser != "" && existingUser != account {
		if err := s.writeTarget(windowsCompoundTarget(service, existingUser), existingUser, existingSecret); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err := s.writeTarget(service, account, secret); err != nil {
		return err
	}
	// Clean up any older compound entry for this same account so Get/Delete
	// never observe a stale copy.
	_ = s.deleteTarget(windowsCompoundTarget(service, account))
	return nil
}

func (s *windowsCredentialStore) Get(service, account string) (string, error) {
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	user, secret, err := s.readTarget(service)
	if err == nil && user == account {
		return secret, nil
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	_, secret, err = s.readTarget(windowsCompoundTarget(service, account))
	return secret, err
}

func (s *windowsCredentialStore) Delete(service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	deleted := false
	for _, target := range []string{service, windowsCompoundTarget(service, account)} {
		user, _, err := s.readTarget(target)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if user != account {
			continue
		}
		if err := s.deleteTarget(target); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		deleted = true
	}
	if !deleted {
		return ErrNotFound
	}
	return nil
}

func (s *windowsCredentialStore) readTarget(target string) (string, string, error) {
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return "", "", err
	}
	var cred *winCredential
	r1, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(winCredTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	runtime.KeepAlive(targetPtr)
	if r1 == 0 {
		return "", "", classifyWindowsError("read secret from Windows Credential Manager", callErr)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))

	var blob []byte
	if cred.CredentialBlobSize > 0 && cred.CredentialBlob != nil {
		raw := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize)
		blob = make([]byte, len(raw))
		copy(blob, raw)
		defer clear(blob)
	}
	user := utf16PtrToString(cred.UserName)
	return user, decodeWindowsCredentialBlob(blob), nil
}

func (s *windowsCredentialStore) writeTarget(target, account, secret string) error {
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	userPtr, err := syscall.UTF16PtrFromString(account)
	if err != nil {
		return err
	}
	commentPtr, err := syscall.UTF16PtrFromString("Stored by PackageMaze CLI")
	if err != nil {
		return err
	}
	blob := encodeWindowsCredentialBlob(secret)
	defer clear(blob)
	if len(blob) > winMaxCredentialBlobBytes {
		return fmt.Errorf("secret exceeds Windows Credential Manager %d-byte limit", winMaxCredentialBlobBytes)
	}
	var blobPtr *byte
	if len(blob) > 0 {
		blobPtr = &blob[0]
	}
	cred := winCredential{
		Type:               winCredTypeGeneric,
		TargetName:         targetPtr,
		Comment:            commentPtr,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     blobPtr,
		Persist:            winCredPersistLocalMachine,
		UserName:           userPtr,
	}
	r1, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	runtime.KeepAlive(targetPtr)
	runtime.KeepAlive(userPtr)
	runtime.KeepAlive(commentPtr)
	runtime.KeepAlive(blob)
	if r1 == 0 {
		return classifyWindowsError("store secret in Windows Credential Manager", callErr)
	}
	return nil
}

func (s *windowsCredentialStore) deleteTarget(target string) error {
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r1, _, callErr := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(winCredTypeGeneric),
		0,
	)
	runtime.KeepAlive(targetPtr)
	if r1 == 0 {
		return classifyWindowsError("delete secret from Windows Credential Manager", callErr)
	}
	return nil
}

func classifyWindowsError(action string, err error) error {
	if errno, ok := err.(syscall.Errno); ok {
		switch errno {
		case winErrorNotFound:
			return ErrNotFound
		case winErrorNoSuchLogonSession:
			return fmt.Errorf("%w: no interactive Windows logon session is available", ErrUnavailable)
		}
	}
	return fmt.Errorf("%s: %w", action, err)
}

func utf16PtrToString(ptr *uint16) string {
	if ptr == nil {
		return ""
	}
	const maxUnits = 1 << 15
	units := make([]uint16, 0, 64)
	for i := 0; i < maxUnits; i++ {
		codeUnit := *(*uint16)(unsafe.Add(unsafe.Pointer(ptr), uintptr(i)*2))
		if codeUnit == 0 {
			break
		}
		units = append(units, codeUnit)
	}
	return syscall.UTF16ToString(units)
}
