# Working with invoices

Start with the [TEST client and invoice query](../examples/invoice-query/main.go).
The examples on this page use a `client` and a context carrying the seller's NIP.

- [Search and download](#querying-and-downloading-invoices)
- [Interactive submission](#opening-an-interactive-session-and-sending-invoices)
- [Batch submission](#batch-submission)
- [Session results and UPO](#session-results-and-upo)
- [ZIP export](#exporting-invoices-as-zip)
- [Collective identifiers](#collective-identifiers)
- [QR verification links](#qr-verification-links)

## Querying and downloading invoices

Use `QueryInvoicesMetadata` to search invoice metadata and `GetInvoiceByKsefNumber` to download the invoice XML.

```go
filters := api.InvoiceQueryFilters{
	SubjectType: api.InvoiceQuerySubjectTypeSubject1,
	DateRange: api.InvoiceQueryDateRange{
		DateType: api.InvoiceQueryDateTypeIssue,
		From:     time.Now().AddDate(0, -1, 0),
		To:       api.NewOptNilDateTime(time.Now()),
	},
}

metadata, err := client.QueryInvoicesMetadata(ctx, filters, api.InvoicesQueryMetadataPostParams{
	SortOrder:  api.NewOptInvoicesQueryMetadataPostSortOrder(api.InvoicesQueryMetadataPostSortOrderDesc),
	PageOffset: api.NewOptInt32(0),
	PageSize:   api.NewOptInt32(50),
})
if err != nil {
	panic(err)
}

for _, invoice := range metadata.GetInvoices() {
	fmt.Println(invoice.GetKsefNumber())
}

downloaded, err := client.GetInvoiceByKsefNumber(ctx, "1234567890-20260101-ABCDEF123456-12")
if err != nil {
	panic(err)
}

xmlReader := downloaded.GetResponse()
hash := downloaded.GetXMsMetaHash() // Decoded SHA-256 bytes; nil when the header is absent.

if assigned, ok := downloaded.XMsMetaAcquisitionDate.Get(); ok {
	fmt.Println("KSeF number assigned", assigned)
}
if stored, ok := downloaded.XMsMetaPermanentStorageDate.Get(); ok {
	fmt.Println("Invoice stored in KSeF", stored)
}
fmt.Println(hash)
_ = xmlReader
```

Both date headers are optional strings. Each `Get()` returns the original text and whether KSeF sent that header.

When `metadata.HasMore` is true, increment `PageOffset` and keep the same filters
and page size. If `IsTruncated` is true, narrow the date range to retrieve all results.

## Opening an interactive session and sending invoices

The [submission program](../examples/invoice-submission/main.go) sends one sample
FA(3) invoice to TEST. Set `KSEF_NIP`, `KSEF_TOKEN` and `KSEF_BUYER_NIP` to test
values. Run the program from the repository root so it can load the
[XML template](../invoice_fa_3_type.xml).

```shell
go run ./examples/invoice-submission
```

The example uses `util.ReplacePlaceholdersInXML` to fill in the seller, buyer
and issue date. It generates a fresh AES key and IV using
`aes.GenerateRandom256BitsKey` and `aes.GenerateRandom16BytesIv`, then calls
`OpenInteractiveSession` with the FA(3) form code. Use the same key and IV
for every `SendInvoice` in that session. The program defers `CloseInteractiveSession`
so it also attempts to close the session if submission fails.

## Batch submission

Build a ZIP batch from files or an `InvoiceSource` with the
[batch package](https://pkg.go.dev/github.com/alapierre/go-ksef-client/ksef/batch).
Pass the batch key, IV and file information to `OpenBatchSession`.
Upload the encrypted parts with `SendBatchPart`, then call `CloseBatchSession`.
See the [batch integration test](../ksef/client_batch_test.go) for the full sequence.

## Session results and UPO

A submission reference identifies the request. Check processing status separately
using the session reference from the program. Pass the continuation token to
`SessionInvoices` to retrieve subsequent pages.

```go
statuses, err := client.SessionInvoices(ctx, ref, api.OptString{}, api.NewOptInt32(10))
if err != nil {
    return err
}
for _, invoice := range statuses.GetInvoices() {
    fmt.Println(invoice.GetReferenceNumber(), invoice.GetStatus().Code)
}
```

Use `client.GetUPO(ctx, ref, upoReference)` to download an official receipt
when you have its reference. The optional hash header contains decoded SHA-256 bytes.

## Exporting invoices as ZIP

Invoice export is asynchronous. Start the export with filters and an AES key/IV, poll the status until KSeF returns status code `200`, then download and decrypt the package parts into any `io.Writer`.

The [runnable export example](../examples/invoice-export/main.go) limits polling to five minutes and writes to a new file.

The downloaded output is one complete ZIP stream assembled from decrypted package parts. The example below writes it to a file, but the writer can also be a buffer, pipe, object-storage writer, HTTP response writer, etc.

```go
filters := api.InvoiceQueryFilters{
	SubjectType: api.InvoiceQuerySubjectTypeSubject1,
	DateRange: api.InvoiceQueryDateRange{
		DateType: api.InvoiceQueryDateTypePermanentStorage,
		From:     time.Now().AddDate(0, 0, -7),
		To:       api.NewOptNilDateTime(time.Now()),
	},
}

export, err := client.StartInvoiceExportWithGeneratedKey(ctx, filters, api.OptBool{})
if err != nil {
	panic(err)
}

var status *api.InvoiceExportStatusResponse
for {
	status, err = client.InvoiceExportStatus(ctx, export.ReferenceNumber)
	if err != nil {
		panic(err)
	}
	if status.GetStatus().Code == 200 {
		break
	}
	if status.GetStatus().Code != 100 {
		panic(fmt.Errorf("invoice export failed with status %d: %s", status.GetStatus().Code, status.GetStatus().Description))
	}
	time.Sleep(5 * time.Second)
}

out, err := os.CreateTemp(".", "ksef-test-*.zip")
if err != nil {
	panic(err)
}
defer out.Close()

result, err := client.DownloadInvoiceExport(ctx, status, export.Key, export.IV, out)
if err != nil {
	panic(err)
}

fmt.Println(result.InvoiceCount, result.BytesWritten, result.IsTruncated)
```

If you need to control the AES key and IV yourself, use `StartInvoiceExport(ctx, filters, onlyMetadata, key, iv)`. Persist `export.Key` and `export.IV` together with `export.ReferenceNumber` if the export will be downloaded later.

## Collective identifiers

The client supports all four collective identifier operations:

- `GenerateCollectiveIdentifier` creates an identifier for at least two invoices issued by the same seller. Each invoice can include a payment amount, currency and description.
- `GetCollectiveIdentifierInvoices` retrieves a page of invoices for up to ten collective identifiers. Each item contains its `CollectiveIdentifierNumber` and `DetailsHidden` flag.
- `GetCollectiveIdentifiersByKsefNumber` retrieves a page of identifiers containing a given invoice.
- `QueryCollectiveIdentifiers` searches identifiers using a required creation date range (up to 100 days) and optional filters.

These methods use the existing authenticated client and NIP context. Responses expose the generated body models, including optional fields and continuation tokens.

```go
created, err := client.GenerateCollectiveIdentifier(ctx, []api.CollectiveIdentifierInvoice{
    {
        KsefNumber: api.KsefNumber("1111111111-20260101-111111111111-11"),
        Payment: api.NewOptNilCollectiveIdentifierInvoicePayment(api.CollectiveIdentifierInvoicePayment{
            Amount: 123.45,
            Currency: api.CurrencyCodePLN,
        }),
        Description: api.NewOptNilString("Payment for invoice 1"),
    },
    {KsefNumber: api.KsefNumber("1111111111-20260101-222222222222-22")},
})
if err != nil {
    panic(err)
}

// Keep the same identifiers and page size when requesting subsequent pages.
identifiers := []string{created.CollectiveIdentifierNumber}
var continuationToken api.OptString
for {
    page, err := client.GetCollectiveIdentifierInvoices(ctx, identifiers, continuationToken, api.NewOptInt32(50))
    if err != nil {
        panic(err)
    }
    for _, invoice := range page.Invoices {
        fmt.Println(invoice.KsefNumber, invoice.CollectiveIdentifierNumber, invoice.DetailsHidden)
    }
    next, ok := page.ContinuationToken.Get()
    if !ok || next == "" {
        break
    }
    continuationToken.SetTo(next)
}

related, err := client.GetCollectiveIdentifiersByKsefNumber(ctx,
    "1111111111-20260101-111111111111-11", api.OptString{}, api.NewOptInt32(20))
if err != nil {
    panic(err)
}
fmt.Println(related.CollectiveIdentifiers)

now := time.Now().UTC()
page, err := client.QueryCollectiveIdentifiers(ctx, api.CollectiveIdentifiersQueryPostReq{
    DateCreatedFrom: now.AddDate(0, 0, -30),
    DateCreatedTo: now,
    CreatedInCurrentContext: api.NewOptNilBool(true),
}, api.OptString{}, api.NewOptInt32(20))
if err != nil {
    panic(err)
}
fmt.Println(page.CollectiveIdentifiers)
```

For the first page, pass `api.OptString{}`; `api.OptInt32{}` leaves the page size to the API default. All three query methods return a `ContinuationToken` for the next page. A missing, null or empty token ends pagination. Keep the same filters for subsequent pages.

As with other client methods, HTTP 401 and 403 map to `ErrUnauthorized` and `ErrForbidden`; JSON API exceptions map to `*ApiError`. See [handling HTTP 429](error-handling.md#too-many-requests-support).

## QR verification links

Use [ksef/qr](https://pkg.go.dev/github.com/alapierre/go-ksef-client/ksef/qr)
to build a verification URL from the SHA-256 hash of the invoice XML.
`GenerateVerificationLink` uses the seller NIP and issue date.
`GenerateCertificateVerificationLink` signs a certificate verification link
with the offline key. `CertificateVerificationLinkWithSigner` accepts a custom
signing function. See [the certificate example](../ksef/qr/qr_test.go).

[Back to the SDK overview](../README.md)
