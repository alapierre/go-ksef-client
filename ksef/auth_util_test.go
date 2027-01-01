package ksef

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/alapierre/go-ksef-client/ksef/api"
)

func TestInitWithKsefToken(t *testing.T) {
	const token = "test-token"
	challenge := &api.AuthenticationChallengeResponse{
		Challenge: "20250514-CR-226FB7B000-3ACF9BE4C0-10",
		Timestamp: time.UnixMilli(1782907200123),
	}
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	oldID, newID := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &newKey.PublicKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	certID := sha256.Sum256(der)
	certs, err := json.Marshal([]api.PublicKeyCertificate{{
		Certificate: der, CertificateId: certID[:], PublicKeyId: newID,
		ValidFrom: cert.NotBefore, ValidTo: cert.NotAfter,
		Usage: []api.PublicKeyCertificateUsage{api.PublicKeyCertificateUsageKsefTokenEncryption},
	}})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		authCodes   []int // 0 represents a successful initialization
		refreshCode int
		wantErrCode int
	}{
		{"accepted", []int{0}, 0, 0},
		{"rotated", []int{21470, 0}, 0, 0},
		{"rejected_twice", []int{21470, 21470}, 0, 21470},
		{"retry_failed", []int{21470, 21111}, 0, 21111},
		{"invalid_challenge", []int{21111}, 0, 21111},
		{"refresh_failed", []int{21470}, 21405, 21405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts, refreshes := 0, 0
			exception := func(code int) *http.Response {
				body := fmt.Sprintf(`{"exception":{"exceptionDetailList":[{"exceptionCode":%d,"exceptionDescription":"test error"}]}}`, code)
				return testJSONResponse(400, "application/json", body)
			}
			httpClient := &http.Client{Transport: testRoundTripper(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/v2/security/public-key-certificates":
					refreshes++
					if attempts != 1 || tc.authCodes[0] != 21470 || refreshes != 1 {
						t.Fatalf("unexpected refresh after %d attempts", attempts)
					}
					if tc.refreshCode != 0 {
						return exception(tc.refreshCode), nil
					}
					return testJSONResponse(200, "application/json", string(certs)), nil
				case "/v2/auth/ksef-token":
					if attempts >= len(tc.authCodes) {
						t.Fatal("unexpected extra authentication attempt")
					}
					var req api.InitTokenAuthenticationRequest
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Fatal(err)
					}
					key, id := oldKey, oldID
					if attempts == 1 {
						key, id = newKey, newID
					}
					if req.Challenge != challenge.Challenge || !bytes.Equal(req.PublicKeyId.Value, id) {
						t.Fatalf("attempt %d: unexpected challenge %q or publicKeyId %x", attempts+1, req.Challenge, req.PublicKeyId.Value)
					}
					plain, err := rsa.DecryptOAEP(sha256.New(), nil, key, req.EncryptedToken, nil)
					if err != nil || string(plain) != token+"|1782907200123" {
						t.Fatalf("attempt %d: decrypted payload = %q, err = %v", attempts+1, plain, err)
					}
					code := tc.authCodes[attempts]
					attempts++
					if code != 0 {
						return exception(code), nil
					}
					return testJSONResponse(202, "application/json", `{"referenceNumber":"`+facadeTestRef+`","authenticationToken":{"token":"auth-token","validUntil":"2026-07-01T12:00:00Z"}}`), nil
				default:
					t.Fatalf("unexpected request %s", r.URL.Path)
					return nil, nil
				}
			})}
			auth, err := NewAuthFacade(Test, httpClient)
			if err != nil {
				t.Fatal(err)
			}
			enc, err := NewEncryptionService(Test, httpClient, WithPreloadedKeys(PreloadedKeys{
				TokenRSAPub: &oldKey.PublicKey, TokenPublicKeyID: oldID, TokenValidTo: cert.NotAfter,
				// Both caches are valid, so only a forced refresh should fetch certificates.
				SymmetricRSAPub: &oldKey.PublicKey, SymmetricValidTo: cert.NotAfter,
			}))
			if err != nil {
				t.Fatal(err)
			}
			ctx := Context(context.Background(), "1111111111")
			res, err := auth.InitWithKsefToken(ctx, enc, challenge, token)
			if attempts != len(tc.authCodes) {
				t.Fatalf("authentication attempts = %d, want %d", attempts, len(tc.authCodes))
			}
			if tc.authCodes[0] == 21470 && refreshes != 1 {
				t.Fatalf("certificate refreshes = %d, want 1", refreshes)
			}
			if tc.wantErrCode != 0 {
				var apiErr *ApiError
				if res != nil || !errors.As(err, &apiErr) || !apiErr.hasErrorCode(tc.wantErrCode) {
					t.Fatalf("response = %v, error = %v, want KSeF error %d", res, err, tc.wantErrCode)
				}
				return
			}
			if err != nil || res == nil || res.ReferenceNumber != facadeTestRef || res.AuthenticationToken.Token != "auth-token" {
				t.Fatalf("unexpected initialization response %v, err = %v", res, err)
			}
		})
	}
}

func TestWithKsefTokenResultRedeemsInitializedToken(t *testing.T) {
	const ref = "20250514-AU-2DFC46C000-3AC6D5877F-D4"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyID := sha256.Sum256(spki)
	var paths []string
	httpClient := &http.Client{Transport: testRoundTripper(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/v2/auth/challenge":
			return testJSONResponse(200, "application/json", `{"challenge":"20250514-CR-226FB7B000-3ACF9BE4C0-10","timestamp":"2026-07-01T12:00:00Z","timestampMs":1782907200000,"clientIp":"127.0.0.1"}`), nil
		case "/v2/auth/ksef-token":
			var body struct {
				PublicKeyID string `json:"publicKeyId"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if want := base64.StdEncoding.EncodeToString(keyID[:]); body.PublicKeyID != want {
				t.Fatalf("publicKeyId = %q, want %q", body.PublicKeyID, want)
			}
			return testJSONResponse(202, "application/json", `{"referenceNumber":"`+ref+`","authenticationToken":{"token":"auth-token","validUntil":"2026-07-01T12:00:00Z"}}`), nil
		case "/v2/auth/rev2/" + ref:
			return authRev2Response(facadePollSuccess), nil
		case "/v2/auth/token/redeem":
			return testJSONResponse(200, "application/json", `{"accessToken":{"token":"access","validUntil":"2026-07-01T12:00:00Z"},"refreshToken":{"token":"refresh","validUntil":"2026-07-02T12:00:00Z"}}`), nil
		default:
			t.Fatalf("unexpected request %s", r.URL.Path)
			return nil, nil
		}
	})}
	auth, err := NewAuthFacade(Test, httpClient)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := NewEncryptionService(Test, httpClient, WithPreloadedKeys(PreloadedKeys{
		TokenRSAPub: &key.PublicKey, TokenValidTo: time.Now().Add(time.Hour),
	}))
	if err != nil {
		t.Fatal(err)
	}
	res, err := WithKsefTokenResult(Context(context.Background(), "1111111111"), auth, enc, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	if res.ReferenceNumber != ref || res.Tokens.AccessToken.Token != "access" || res.Tokens.RefreshToken.Token != "refresh" {
		t.Fatalf("unexpected auth result: %#v", res)
	}
	if !slices.Equal(paths, []string{"/v2/auth/challenge", "/v2/auth/ksef-token", "/v2/auth/rev2/" + ref, "/v2/auth/token/redeem"}) {
		t.Fatalf("unexpected requests: %v", paths)
	}
}
