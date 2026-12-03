package ksef

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/alapierre/go-ksef-client/ksef/api"
	"github.com/stretchr/testify/require"
)

const (
	enrollmentRef      = "20251010-EH-1B6C9EB000-4B15D3AEB9-89"
	enrollmentPath     = "/v2/certificates/enrollments"
	enrollmentSerial   = "00000000000000AB"
	enrollmentAccepted = `{"referenceNumber":"` + enrollmentRef + `","timestamp":"2026-12-01T10:00:00Z"}`
	enrollmentPending  = `{"requestDate":"2026-12-01T10:00:00Z","status":{"code":100,"description":"Pending"}}`
	enrollmentDone     = `{"requestDate":"2026-12-01T10:00:00Z","status":{"code":200,"description":"Issued"},"certificateSerialNumber":"` + enrollmentSerial + `"}`
)

func TestGenerateCertificate(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, certType := range []api.KsefCertificateType{api.KsefCertificateTypeAuthentication, api.KsefCertificateTypeOffline} {
		t.Run(string(certType), func(t *testing.T) {
			opts := CertificateOptions{Name: "Test certificate", Type: certType, PollInterval: time.Millisecond}
			wantSubject := map[string]string{"2.5.4.3": "Test User", "2.5.4.6": "PL"}
			info := map[string]string{"commonName": "Test User", "countryName": "PL"}
			if certType == api.KsefCertificateTypeOffline {
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				require.NoError(t, err)
				opts.PrivateKey = key
				opts.ValidFrom.SetTo(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
				opts.Context.ContextIdentifierType.SetTo(api.CertificateContextIdentifierTypeInternalId)
				opts.Context.ContextIdentifierValue.SetTo(internalTestID)
				info["organizationalUnitName"] = "InternalId-" + internalTestID
				info["organizationName"] = "Test organization"
				info["organizationIdentifier"] = "TEST-123"
				wantSubject["2.5.4.11"] = info["organizationalUnitName"]
				wantSubject["2.5.4.10"] = info["organizationName"]
				wantSubject["2.5.4.97"] = info["organizationIdentifier"]
			} else {
				info["givenName"], info["surname"], info["serialNumber"], info["uniqueIdentifier"] = "Łukasz Jan", "Test", "TEST-123", "ABC-42"
				wantSubject["2.5.4.42"], wantSubject["2.5.4.4"], wantSubject["2.5.4.5"], wantSubject["2.5.4.45"] = "Łukasz Jan", "Test", "TEST-123", "ABC-42"
			}
			var calls []string
			var csr *x509.CertificateRequest
			polls := 0
			client := newTestClient(t, func(r *http.Request) (*http.Response, error) {
				require.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
				calls = append(calls, r.Method+" "+r.URL.Path)
				switch r.URL.Path {
				case enrollmentPath + "/data":
					if opts.PrivateKey == nil {
						require.Empty(t, r.URL.RawQuery)
					} else {
						require.Equal(t, "InternalId", r.URL.Query().Get("contextIdentifierType"))
						require.Equal(t, internalTestID, r.URL.Query().Get("contextIdentifierValue"))
					}
					b, err := json.Marshal(info)
					require.NoError(t, err)
					return testJSONResponse(200, "application/json", string(b)), nil
				case enrollmentPath:
					var req struct {
						CertificateName, CertificateType string
						Csr                              []byte
						ValidFrom                        *time.Time
					}
					require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
					require.Equal(t, opts.Name, req.CertificateName)
					require.Equal(t, string(certType), req.CertificateType)
					if opts.ValidFrom.Set {
						require.NotNil(t, req.ValidFrom)
						require.Equal(t, opts.ValidFrom.Value, *req.ValidFrom)
					} else {
						require.Nil(t, req.ValidFrom)
					}
					var err error
					csr, err = x509.ParseCertificateRequest(req.Csr)
					require.NoError(t, err)
					require.NoError(t, csr.CheckSignature())
					var rdns pkix.RDNSequence
					_, err = asn1.Unmarshal(csr.RawSubject, &rdns)
					require.NoError(t, err)
					require.Len(t, rdns, len(wantSubject))
					actual := map[string]string{}
					for _, rdn := range rdns {
						require.Len(t, rdn, 1)
						actual[rdn[0].Type.String()] = rdn[0].Value.(string)
					}
					require.Equal(t, wantSubject, actual)
					return testJSONResponse(202, "application/json", enrollmentAccepted), nil
				case enrollmentPath + "/" + enrollmentRef:
					polls++
					if polls == 1 {
						return testJSONResponse(200, "application/json", enrollmentPending), nil
					}
					return testJSONResponse(200, "application/json", enrollmentDone), nil
				case "/v2/certificates/retrieve":
					body, err := io.ReadAll(r.Body)
					require.NoError(t, err)
					assertJSONEqual(t, `{"certificateSerialNumbers":["`+enrollmentSerial+`"]}`, body)
					tmpl := &x509.Certificate{SerialNumber: big.NewInt(0xab), RawSubject: csr.RawSubject, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
					der, err := x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{Subject: pkix.Name{CommonName: "Test CA"}}, csr.PublicKey, caKey)
					require.NoError(t, err)
					response := testJSONResponse(200, "application/json", fmt.Sprintf(`{"certificates":[{"certificate":%q,"certificateName":%q,"certificateSerialNumber":%q,"certificateType":%q}]}`, base64.StdEncoding.EncodeToString(der), opts.Name, enrollmentSerial, certType))
					response.Header.Set("X-System-Warning", "final")
					return response, nil
				default:
					t.Fatalf("unexpected request %s", r.URL)
					return nil, nil
				}
			})
			result, metadata, err := client.GenerateCertificateWithMetadata(context.Background(), opts)
			require.NoError(t, err)
			require.Equal(t, []string{"GET " + enrollmentPath + "/data", "POST " + enrollmentPath, "GET " + enrollmentPath + "/" + enrollmentRef, "GET " + enrollmentPath + "/" + enrollmentRef, "POST /v2/certificates/retrieve"}, calls)
			require.Equal(t, "final", string(metadata.XSystemWarning.Value))
			require.Equal(t, api.ReferenceNumber(enrollmentRef), result.ReferenceNumber)
			require.Equal(t, enrollmentSerial, result.SerialNumber)
			require.True(t, result.PrivateKey.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(result.Certificate.PublicKey))
			if opts.PrivateKey != nil {
				require.Same(t, opts.PrivateKey, result.PrivateKey)
			} else {
				require.Equal(t, x509.ECDSAWithSHA256, csr.SignatureAlgorithm)
			}
		})
	}
}

func TestGenerateCertificateInterruptedEnrollment(t *testing.T) {
	for _, test := range []string{"rejected", "rate limited", "canceled", "missing serial", "empty retrieval"} {
		t.Run(test, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			submitted := 0
			client := newTestClient(t, func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case enrollmentPath + "/data":
					return testJSONResponse(200, "application/json", `{"commonName":"Test","countryName":"PL"}`), nil
				case enrollmentPath:
					submitted++
					return testJSONResponse(202, "application/json", enrollmentAccepted), nil
				case enrollmentPath + "/" + enrollmentRef:
					switch test {
					case "rejected":
						return testJSONResponse(200, "application/json", `{"requestDate":"2026-12-01T10:00:00Z","status":{"code":400,"description":"Rejected","details":["Limit exceeded"]}}`), nil
					case "rate limited":
						response := testJSONResponse(429, "application/json", `{"status":{"code":429,"description":"Too Many Requests","details":[]}}`)
						response.Header.Set("Retry-After", "30")
						return response, nil
					case "canceled":
						cancel()
						return testJSONResponse(200, "application/json", enrollmentPending), nil
					case "missing serial":
						return testJSONResponse(200, "application/json", `{"requestDate":"2026-12-01T10:00:00Z","status":{"code":200,"description":"Issued"}}`), nil
					case "empty retrieval":
						return testJSONResponse(200, "application/json", enrollmentDone), nil
					}
				case "/v2/certificates/retrieve":
					require.Equal(t, "empty retrieval", test)
					return testJSONResponse(200, "application/json", `{"certificates":[]}`), nil
				}
				t.Fatalf("unexpected request %s", r.URL)
				return nil, nil
			})
			got, err := client.GenerateCertificate(ctx, CertificateOptions{Name: "Test certificate", Type: api.KsefCertificateTypeOffline})
			require.Error(t, err)
			require.NotNil(t, got.PrivateKey)
			require.Nil(t, got.Certificate)
			require.Equal(t, api.ReferenceNumber(enrollmentRef), got.ReferenceNumber)
			require.Equal(t, 1, submitted)
			switch test {
			case "canceled":
				require.ErrorIs(t, err, context.Canceled)
			case "rejected":
				var status *CertificateEnrollmentError
				require.ErrorAs(t, err, &status)
				require.Equal(t, int32(400), status.Status.Code)
				require.Equal(t, []string{"Limit exceeded"}, status.Status.Details.Value)
			case "rate limited":
				var apiErr *ApiError
				require.ErrorAs(t, err, &apiErr)
				require.Equal(t, 429, apiErr.Status)
				require.Equal(t, 30, int(apiErr.RetryAfter.Value))
			case "empty retrieval":
				require.Equal(t, enrollmentSerial, got.SerialNumber)
			}
		})
	}
}

func TestGenerateCertificateRequiresRequestedScope(t *testing.T) {
	client := newTestClient(t, func(r *http.Request) (*http.Response, error) {
		require.Equal(t, enrollmentPath+"/data", r.URL.Path)
		return testJSONResponse(200, "application/json", `{"commonName":"Test","countryName":"PL"}`), nil
	})
	_, err := client.GenerateCertificate(context.Background(), CertificateOptions{Name: "Test cert", Type: api.KsefCertificateTypeOffline, Context: api.CertificatesEnrollmentsDataGetParams{
		ContextIdentifierType:  api.NewOptCertificateContextIdentifierType(api.CertificateContextIdentifierTypeNip),
		ContextIdentifierValue: api.NewOptString("1111111111"),
	}})
	require.ErrorContains(t, err, "context")
}

func TestRetrieveIssuedCertificateChecksKeySerialAndScope(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	const scope = "nip-1111111111"
	for _, tc := range []struct {
		name      string
		publicKey crypto.PublicKey
		serial    int64
		unit      string
	}{
		{"wrong key", other.Public(), 0xab, scope},
		{"wrong serial", key.Public(), 0xac, scope},
		{"missing scope", key.Public(), 0xab, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{SerialNumber: big.NewInt(tc.serial)}
			if tc.unit != "" {
				template.Subject.OrganizationalUnit = []string{tc.unit}
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, tc.publicKey, other)
			require.NoError(t, err)
			client := newTestClient(t, func(*http.Request) (*http.Response, error) {
				return testJSONResponse(200, "application/json", fmt.Sprintf(`{"certificates":[{"certificate":%q,"certificateName":"Test cert","certificateSerialNumber":%q,"certificateType":"Offline"}]}`, base64.StdEncoding.EncodeToString(der), enrollmentSerial)), nil
			})
			cert, _, err := client.retrieveIssuedCertificate(context.Background(), enrollmentSerial, api.KsefCertificateTypeOffline, key, scope)
			require.Error(t, err)
			require.Nil(t, cert)
		})
	}
}
