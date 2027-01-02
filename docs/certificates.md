# Obtaining a KSeF certificate

Use an authenticated client whose session permits certificate enrollment, for example
a session opened with XAdES. `GenerateCertificate` fetches the subject from KSeF,
signs a PKCS#10 request locally, submits it, polls its status and downloads the issued
certificate. The default key is ECDSA P-256. To use a key you have already persisted,
pass a P-256 or RSA-2048 `crypto.Signer` in `PrivateKey`.

```go
ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
defer cancel()

issued, err := client.GenerateCertificate(ctx, ksef.CertificateOptions{
    Name: "Offline invoicing",
    Type: api.KsefCertificateTypeOffline,
})
if err != nil {
    // A non-nil result holds the local key and any identifiers already received.
    // Preserve these before returning the error.
    return err
}
// issued.Certificate.Raw is DER. Store it with issued.PrivateKey in your key store.
```

Set `Type` to `api.KsefCertificateTypeAuthentication` for an authentication certificate.
`ValidFrom` optionally sets the start of validity. To request a context restriction,
set both `Context.ContextIdentifierType` and `Context.ContextIdentifierValue`.
The client includes the organizational unit returned by KSeF in the CSR and checks
the scope, serial number and public key on retrieval.

Polling checks the status immediately and waits five seconds between pending responses
by default. Set `PollInterval` to change this delay. A terminal enrollment failure
returns a `*ksef.CertificateEnrollmentError` with the KSeF status and details.
HTTP errors retain their `*ksef.ApiError` information, including `RetryAfter` on HTTP 429.
If polling is interrupted after acceptance, use the returned `ReferenceNumber` with
`api.Client.CertificatesEnrollmentsReferenceNumberGet` to continue checking the same request.
Once you have the `SerialNumber`, use `api.Client.CertificatesRetrievePost` to retry
the download. `GenerateCertificateWithMetadata` also returns headers from the download.

For the signing step, see [XAdES authentication](authentication.md#xades-authentication).
For offline invoice verification, see [QR verification links](invoices.md#qr-verification-links).

[Back to the SDK overview](../README.md)
