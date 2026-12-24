package doctor

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const (
	maxHexPublicKeyBytes = 64 * 1024
	minHexPublicKeyBits  = 2048
)

var errNotHexPublicKey = errors.New("the body is not one RSA public key in PEM form")

// readHexPublicKey reads a repository's public key from an untrusted body. The
// error never quotes the body.
func readHexPublicKey(body io.Reader) (*rsa.PublicKey, error) {
	content, err := io.ReadAll(io.LimitReader(body, maxHexPublicKeyBytes+1))
	if err != nil {
		return nil, errors.New("the public key could not be read to its end")
	}
	if len(content) > maxHexPublicKeyBytes {
		return nil, errors.New("the body is larger than a public key")
	}
	block, rest := pem.Decode(content)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errNotHexPublicKey
	}
	var key *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		if parsed, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			key, _ = parsed.(*rsa.PublicKey)
		}
	case "RSA PUBLIC KEY":
		if parsed, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
			key = parsed
		}
	}
	if key == nil {
		return nil, errNotHexPublicKey
	}
	if key.N.BitLen() < minHexPublicKeyBits {
		return nil, fmt.Errorf("the RSA public key is shorter than %d bits", minHexPublicKeyBits)
	}
	return key, nil
}

// hexFingerprint is the fingerprint Hex prints and --fetch-public-key expects:
// OpenSSH's, over the SSH wire encoding of the key, not over its PEM or DER.
func hexFingerprint(key *rsa.PublicKey) string {
	var wire []byte
	for _, field := range [][]byte{[]byte("ssh-rsa"), sshInteger(big.NewInt(int64(key.E))), sshInteger(key.N)} {
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(field)))
		wire = append(wire, field...)
	}
	digest := sha256.Sum256(wire)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

// sshInteger is the body of an SSH mpint for a positive number: big-endian,
// with a zero byte in front when the top bit is set.
func sshInteger(value *big.Int) []byte {
	encoded := value.Bytes()
	if len(encoded) > 0 && encoded[0]&0x80 != 0 {
		return append([]byte{0}, encoded...)
	}
	return encoded
}
