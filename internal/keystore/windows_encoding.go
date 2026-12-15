package keystore

import (
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"
)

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
// fallback for externally created UTF-8 credentials).
func decodeWindowsCredentialBlob(blob []byte) string {
	if len(blob) == 0 {
		return ""
	}
	if len(blob)%2 == 0 {
		codeUnits := make([]uint16, len(blob)/2)
		for i := range codeUnits {
			codeUnits[i] = binary.LittleEndian.Uint16(blob[i*2:])
		}
		// Strip optional UTF-16LE BOM if written by another tool.
		if len(codeUnits) > 0 && codeUnits[0] == 0xFEFF {
			codeUnits = codeUnits[1:]
		}
		decoded := string(utf16.Decode(codeUnits))
		if !containsNUL(decoded) && utf8.ValidString(decoded) {
			return decoded
		}
	}
	return string(blob)
}

func containsNUL(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == 0 {
			return true
		}
	}
	return false
}
