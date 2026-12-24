package hexrepo

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const feedToken = "maze_ci_hex_secret"

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func fetchFrom(t *testing.T, transport roundTrip) (string, error) {
	t.Helper()
	source := FetchPublicKey(context.Background(), &http.Client{Transport: transport})
	return source("acme/hex", mustURL(t, "https://pkg.packagemaze.com/acme/hex"), feedToken)
}

func publicKeyPEM(t *testing.T, key crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func rsaKey(t *testing.T, bits int) *rsa.PublicKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return &key.PublicKey
}

func TestFetchPublicKeyAsksTheFeedWithTheTokenAndKeepsOnlyTheKey(t *testing.T) {
	key := rsaKey(t, 2048)
	want := publicKeyPEM(t, key)
	pkcs1 := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(key)}))
	withHeaders := strings.Replace(want, "KEY-----\n", "KEY-----\nComment: $(id) `id` \">>\n\n", 1)
	for name, body := range map[string]string{
		"as served":            want,
		"PKCS #1":              pkcs1,
		"text before the key":  "'; $(id) `id` \">>\n" + want,
		"headers in the block": withHeaders,
	} {
		got, err := fetchFrom(t, func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodGet || request.URL.String() != "https://pkg.packagemaze.com/acme/hex/public_key" ||
				request.Header.Get("Authorization") != "Bearer "+feedToken {
				t.Errorf("request = %s %s", request.Method, request.URL)
			}
			return answer(http.StatusOK, body), nil
		})
		if err != nil || got != want {
			t.Errorf("%s: key = %q, err = %v", name, got, err)
		}
	}
}

func TestFetchPublicKeyRefusesAnythingButOneRSAPublicKey(t *testing.T) {
	good := publicKeyPEM(t, rsaKey(t, 2048))
	elliptic, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct{ body, want string }{
		"empty":            {"", "not PEM"},
		"HTML":             {"<html>raw-body-marker</html>", "not PEM"},
		"two keys":         {good + good, "more than one PEM block"},
		"trailing text":    {good + "raw-body-marker", "more than one PEM block"},
		"damaged":          {"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "not an RSA public key"},
		"damaged PKCS #1":  {"-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\n", "not an RSA public key"},
		"another label":    {strings.ReplaceAll(good, "PUBLIC KEY", "CERTIFICATE"), "not an RSA public key"},
		"an EC key":        {publicKeyPEM(t, &elliptic.PublicKey), "not an RSA public key"},
		"a short RSA key":  {publicKeyPEM(t, rsaKey(t, 1024)), "1024-bit"},
		"an endless reply": {good + strings.Repeat("\n", maxPublicKeyBytes), "larger than"},
	} {
		key, err := fetchFrom(t, func(*http.Request) (*http.Response, error) { return answer(http.StatusOK, test.body), nil })
		if err == nil || key != "" || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), "Feed acme/hex") {
			t.Errorf("%s: key = %q, err = %v, want %q", name, key, err, test.want)
		} else if strings.Contains(err.Error(), "raw-body-marker") {
			t.Errorf("%s: the error repeats the response: %v", name, err)
		}
	}
}

func TestFetchPublicKeyErrorsNameTheStatusButNeverAMissingFeedOrTheToken(t *testing.T) {
	for _, status := range []int{401, 403, 404, 500} {
		_, err := fetchFrom(t, func(*http.Request) (*http.Response, error) { return answer(status, "raw-body-marker "+feedToken), nil })
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", status)) {
			t.Fatalf("HTTP %d: err = %v", status, err)
		}
		text := strings.ToLower(err.Error())
		if strings.Contains(text, "not found") || strings.Contains(text, "does not exist") || strings.Contains(text, "raw-body-marker") || strings.Contains(text, feedToken) {
			t.Errorf("HTTP %d: err = %v", status, err)
		}
	}
	_, err := fetchFrom(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
	if err == nil || !strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), feedToken) {
		t.Errorf("transport failure: err = %v", err)
	}
}

func TestFetchPublicKeyFollowsNoRedirect(t *testing.T) {
	for _, location := range []string{"https://elsewhere.example/public_key?t=" + feedToken, "/login"} {
		requests := 0
		_, err := fetchFrom(t, func(*http.Request) (*http.Response, error) {
			requests++
			response := answer(http.StatusFound, "")
			response.Header.Set("Location", location)
			return response, nil
		})
		if requests != 1 || err == nil || !strings.Contains(err.Error(), "redirect") || strings.Contains(err.Error(), feedToken) {
			t.Errorf("redirect to %s: %d requests, err = %v", location, requests, err)
		}
	}
}
