package keystore

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"
)

// winMaxCredentialBlobBytes is Windows CRED_MAX_CREDENTIAL_BLOB_SIZE (5 * 512).
const winMaxCredentialBlobBytes = 2560

// windowsCompoundTarget matches Python keyring's WinVaultKeyring compound
// target format when multiple accounts share one service name.
func windowsCompoundTarget(service, account string) string {
	return account + "@" + service
}

// encodeWindowsCredentialBlob encodes a secret as UTF-16LE bytes without a BOM
// or trailing NUL, matching Windows Credential Manager and Python's keyring.
func encodeWindowsCredentialBlob(secret string) []byte {
	encoded := utf16.Encode([]rune(secret))
	out := make([]byte, len(encoded)*2)
	for i, codeUnit := range encoded {
		binary.LittleEndian.PutUint16(out[i*2:], codeUnit)
	}
	return out
}

// decodeWindowsCredentialBlob decodes a UTF-16LE credential blob (with UTF-8
// fallback for externally created UTF-8 credentials). Even-length valid UTF-8
// blobs without a NUL byte or UTF-16LE BOM are returned as UTF-8 instead of
// being misinterpreted as UTF-16LE.
func decodeWindowsCredentialBlob(blob []byte) string {
	if len(blob) == 0 || len(blob)%2 != 0 {
		return string(blob)
	}
	hasBOM := len(blob) >= 2 && blob[0] == 0xFF && blob[1] == 0xFE
	if !hasBOM && bytes.IndexByte(blob, 0) < 0 && utf8.Valid(blob) {
		return string(blob)
	}
	codeUnits := make([]uint16, len(blob)/2)
	for i := range codeUnits {
		codeUnits[i] = binary.LittleEndian.Uint16(blob[i*2:])
	}
	if len(codeUnits) > 0 && codeUnits[0] == 0xFEFF {
		codeUnits = codeUnits[1:]
	}
	for i := 0; i < len(codeUnits); i++ {
		u := codeUnits[i]
		switch {
		case utf16.IsSurrogate(rune(u)) && u < 0xDC00 && i+1 < len(codeUnits) && codeUnits[i+1] >= 0xDC00 && codeUnits[i+1] <= 0xDFFF:
			i++
		case utf16.IsSurrogate(rune(u)):
			return string(blob)
		}
	}
	decoded := string(utf16.Decode(codeUnits))
	if containsNUL(decoded) || !utf8.ValidString(decoded) {
		return string(blob)
	}
	return decoded
}

func containsNUL(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == 0 {
			return true
		}
	}
	return false
}
