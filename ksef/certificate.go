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
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/alapierre/go-ksef-client/ksef/api"
)

// CertificateOptions configures a KSeF Authentication or Offline certificate.
type CertificateOptions struct {
	Name      string
	Type      api.KsefCertificateType
	ValidFrom api.OptNilDateTime
	// Context optionally restricts the certificate to the given context type and value.
	Context api.CertificatesEnrollmentsDataGetParams
	// PrivateKey can be an existing P-256 or RSA-2048 signer. Nil generates a fresh P-256 key.
	PrivateKey crypto.Signer `json:"-"`
	// PollInterval is the delay between pending status checks. Zero uses five seconds.
	PollInterval time.Duration
}

// GeneratedCertificate holds the local key and the certificate issued by KSeF.
// After a submission attempt, a non-nil result can accompany an error.
// ReferenceNumber is available once KSeF acknowledges the request, and
// SerialNumber once KSeF confirms issuance. Certificate is set only on success.
type GeneratedCertificate struct {
	PrivateKey      crypto.Signer `json:"-"`
	ReferenceNumber api.ReferenceNumber
	SerialNumber    string
	Certificate     *x509.Certificate
}

// CertificateEnrollmentError reports a terminal enrollment status returned by KSeF.
type CertificateEnrollmentError struct {
	Status api.StatusInfo
}

func (e *CertificateEnrollmentError) Error() string {
	return fmt.Sprintf("KSeF certificate enrollment status %d: %s", e.Status.Code, e.Status.Description)
}

// GenerateCertificate signs an enrollment request, waits for issuance and retrieves the certificate.
// Use a context deadline to bound polling. On error, retain any returned key and reference number.
func (c *Client) GenerateCertificate(ctx context.Context, opts CertificateOptions) (*GeneratedCertificate, error) {
	result, _, err := c.GenerateCertificateWithMetadata(ctx, opts)
	return result, err
}

// GenerateCertificateWithMetadata is GenerateCertificate with headers from the final retrieval.
func (c *Client) GenerateCertificateWithMetadata(ctx context.Context, opts CertificateOptions) (*GeneratedCertificate, ResponseMetadata, error) {
	req := api.CertificatesEnrollmentsPostReq{CertificateName: opts.Name, CertificateType: opts.Type, ValidFrom: opts.ValidFrom}
	if err := req.Validate(); err != nil {
		return nil, ResponseMetadata{}, err
	}
	if opts.PollInterval < 0 {
		return nil, ResponseMetadata{}, fmt.Errorf("certificate poll interval must be non-negative")
	}
	if opts.PollInterval == 0 {
		opts.PollInterval = 5 * time.Second
	}
	data, err := c.certificateEnrollmentData(ctx, opts.Context)
	if err != nil {
		return nil, ResponseMetadata{}, err
	}
	key := opts.PrivateKey
	if key == nil {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, ResponseMetadata{}, err
		}
	}
	req.Csr, err = createCertificateCSR(*data, key)
	if err != nil {
		return nil, ResponseMetadata{}, err
	}

	result := &GeneratedCertificate{PrivateKey: key}
	res, err := c.raw.CertificatesEnrollmentsPost(ctx, api.NewOptCertificatesEnrollmentsPostReq(req))
	if err != nil {
		return result, ResponseMetadata{}, fmt.Errorf("submit certificate enrollment: %w", err)
	}
	enrolled, ok := res.(*api.EnrollCertificateResponseHeaders)
	if !ok {
		return result, ResponseMetadata{}, responseAPIError(res, http.StatusBadRequest)
	}
	result.ReferenceNumber = enrolled.Response.ReferenceNumber
	result.SerialNumber, err = c.waitForCertificateSerial(ctx, result.ReferenceNumber, opts.PollInterval)
	if err != nil {
		return result, ResponseMetadata{}, err
	}
	cert, meta, err := c.retrieveIssuedCertificate(ctx, result.SerialNumber, opts.Type, key, data.OrganizationalUnitName.Or(""))
	result.Certificate = cert
	return result, meta, err
}

func (c *Client) certificateEnrollmentData(ctx context.Context, params api.CertificatesEnrollmentsDataGetParams) (*api.CertificateEnrollmentDataResponse, error) {
	kind, scoped := params.ContextIdentifierType.Get()
	value, hasValue := params.ContextIdentifierValue.Get()
	if scoped != hasValue || (scoped && value == "") {
		return nil, fmt.Errorf("certificate context requires both type and value")
	}
	data, err := c.raw.CertificatesEnrollmentsDataGet(ctx, params)
	if err != nil {
		return nil, err
	}
	info, ok := data.(*api.CertificateEnrollmentDataResponseHeaders)
	if !ok {
		return nil, responseAPIError(data, http.StatusBadRequest)
	}
	unit := info.Response.OrganizationalUnitName.Or("")
	// Older servers can ignore the optional query parameters. Check the returned scope before signing.
	if scoped && !sameCertificateUnit(unit, string(kind)+"-"+value) {
		return nil, fmt.Errorf("enrollment data does not match the requested certificate context")
	}
	return &info.Response, nil
}

func (c *Client) retrieveIssuedCertificate(ctx context.Context, serial string, certType api.KsefCertificateType, key crypto.Signer, unit string) (*x509.Certificate, ResponseMetadata, error) {
	retrieve := api.CertificatesRetrievePostReq{CertificateSerialNumbers: []string{serial}}
	response, err := c.raw.CertificatesRetrievePost(ctx, api.NewOptCertificatesRetrievePostReq(retrieve))
	if err != nil {
		return nil, ResponseMetadata{}, err
	}
	issued, ok := response.(*api.RetrieveCertificatesResponseHeaders)
	if !ok {
		return nil, ResponseMetadata{}, responseAPIError(response, http.StatusBadRequest)
	}
	for _, item := range issued.Response.Certificates {
		if item.CertificateSerialNumber != serial || item.CertificateType != certType {
			continue
		}
		cert, err := x509.ParseCertificate(item.Certificate)
		if err != nil {
			return nil, ResponseMetadata{}, fmt.Errorf("parse issued certificate: %w", err)
		}
		pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
		matchKey := ok && pub.Equal(cert.PublicKey)
		if fmt.Sprintf("%016X", cert.SerialNumber) != serial || !matchKey {
			return nil, ResponseMetadata{}, fmt.Errorf("issued certificate does not match enrollment serial number or public key")
		}
		var expectedUnits []string
		if unit != "" {
			expectedUnits = []string{unit}
		}
		if !slices.EqualFunc(cert.Subject.OrganizationalUnit, expectedUnits, sameCertificateUnit) {
			return nil, ResponseMetadata{}, fmt.Errorf("issued certificate does not match enrollment context")
		}
		return cert, responseMetadata(issued), nil
	}
	return nil, ResponseMetadata{}, fmt.Errorf("retrieval did not return the issued %s certificate %s", certType, serial)
}

func sameCertificateUnit(a, b string) bool {
	prefixA, valueA, okA := strings.Cut(a, "-")
	prefixB, valueB, okB := strings.Cut(b, "-")
	return okA && okB && strings.EqualFold(prefixA, prefixB) && valueA == valueB
}

func (c *Client) waitForCertificateSerial(ctx context.Context, ref api.ReferenceNumber, interval time.Duration) (string, error) {
	params := api.CertificatesEnrollmentsReferenceNumberGetParams{ReferenceNumber: ref}
	for {
		res, err := c.raw.CertificatesEnrollmentsReferenceNumberGet(ctx, params)
		if err != nil {
			return "", err
		}
		response, ok := res.(*api.CertificateEnrollmentStatusResponseHeaders)
		if !ok {
			return "", responseAPIError(res, http.StatusBadRequest)
		}
		status := response.Response.Status
		switch status.Code {
		case 100:
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(interval):
			}
		case 200:
			serial := response.Response.CertificateSerialNumber.Or("")
			if serial == "" {
				return "", fmt.Errorf("completed certificate enrollment has no serial number")
			}
			return serial, nil
		default:
			return "", &CertificateEnrollmentError{Status: status}
		}
	}
}

// createCertificateCSR preserves the enrollment subject and emits one attribute per RDN.
func createCertificateCSR(data api.CertificateEnrollmentDataResponse, key crypto.Signer) ([]byte, error) {
	v := reflect.ValueOf(key)
	if !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil()) {
		return nil, fmt.Errorf("nil certificate signer")
	}
	var algorithm x509.SignatureAlgorithm
	switch pub := key.Public().(type) {
	case *ecdsa.PublicKey:
		if pub == nil || pub.Curve != elliptic.P256() {
			return nil, fmt.Errorf("KSeF requires a P-256 EC key")
		}
		algorithm = x509.ECDSAWithSHA256
	case *rsa.PublicKey:
		if pub == nil || pub.N == nil || pub.N.BitLen() != 2048 {
			return nil, fmt.Errorf("KSeF requires a 2048-bit RSA key")
		}
		algorithm = x509.SHA256WithRSA
	default:
		return nil, fmt.Errorf("unsupported KSeF certificate public key %T", pub)
	}

	subject := pkix.Name{CommonName: data.CommonName, Country: []string{data.CountryName}, SerialNumber: data.SerialNumber.Or("")}
	for _, field := range []struct {
		oid   int
		value api.OptNilString
	}{
		{4, data.Surname}, {10, data.OrganizationName}, {11, data.OrganizationalUnitName},
		{42, data.GivenName}, {45, data.UniqueIdentifier}, {97, data.OrganizationIdentifier},
	} {
		if value, ok := field.value.Get(); ok {
			subject.ExtraNames = append(subject.ExtraNames, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, field.oid}, Value: value})
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, SignatureAlgorithm: algorithm}, key)
}
