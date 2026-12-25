package hexrepo

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

const (
	// maxPublicKeyBytes is far above any RSA public key in PEM form.
	maxPublicKeyBytes = 16 << 10
	// minPublicKeyBits is the smallest RSA key still considered safe.
	minPublicKeyBits = 2048
)

// PublicKeySource returns a Feed's RSA public key as PEM.
type PublicKeySource func(reference string, feedURL *url.URL, token string) (string, error)

// NoPublicKey is the source for a Token that cannot install: it returns an
// empty key, which leaves Hex.pm's keys in the clients' configuration.
func NoPublicKey(string, *url.URL, string) (string, error) {
	return "", nil
}

// FetchPublicKey reads the key from the Feed itself, with the Token. It
// follows no redirect, so the Token goes only to the Feed's own origin.
func FetchPublicKey(ctx context.Context, client *http.Client) PublicKeySource {
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return func(reference string, feedURL *url.URL, token string) (string, error) {
		body, err := getPublicKey(ctx, &direct, repositoryURL(feedURL)+"/public_key", token)
		if err != nil {
			return "", fmt.Errorf("fetch the public key of Feed %s: %w", reference, err)
		}
		key, err := canonicalPublicKey(body)
		if err != nil {
			return "", fmt.Errorf("the public key of Feed %s is not usable: %w", reference, err)
		}
		return key, nil
	}
}

func getPublicKey(ctx context.Context, client *http.Client, endpoint string, token string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("the Feed URL is not usable")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, statusError(response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxPublicKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the response: %w", err)
	}
	if len(body) > maxPublicKeyBytes {
		return nil, fmt.Errorf("the response is larger than %d bytes", maxPublicKeyBytes)
	}
	return body, nil
}

// statusError never says that a Feed does not exist, because the status alone
// does not prove it.
func statusError(status int) error {
	switch {
	case status >= 300 && status < 400:
		return fmt.Errorf("PackageMaze answered HTTP %d, a redirect, which maze does not follow with a Token", status)
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound:
		return fmt.Errorf("PackageMaze answered HTTP %d; check the Feed name and that the Token may read the Feed", status)
	default:
		return fmt.Errorf("PackageMaze answered HTTP %d", status)
	}
}

// canonicalPublicKey reads body as one RSA public key and encodes it again,
// so nothing else the response held reaches a file.
func canonicalPublicKey(body []byte) (string, error) {
	block, rest := pem.Decode(body)
	if block == nil {
		return "", errors.New("the response is not PEM")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return "", errors.New("the response holds more than one PEM block")
	}
	key, err := parseRSAPublicKey(block)
	if err != nil {
		return "", err
	}
	if key.N.BitLen() < minPublicKeyBits {
		return "", fmt.Errorf("it is a %d-bit RSA key, below the %d-bit minimum", key.N.BitLen(), minPublicKeyBits)
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", errors.New("the RSA public key cannot be encoded")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func parseRSAPublicKey(block *pem.Block) (*rsa.PublicKey, error) {
	var parsed any
	var err error
	switch block.Type {
	case "PUBLIC KEY":
		parsed, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		parsed, err = x509.ParsePKCS1PublicKey(block.Bytes)
	}
	key, isRSA := parsed.(*rsa.PublicKey)
	if err != nil || !isRSA {
		return nil, errors.New("the response is not an RSA public key")
	}
	return key, nil
}
