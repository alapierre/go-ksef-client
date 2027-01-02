# go-ksef-client — KSeF 2.0 SDK for Go

[![Build](https://github.com/alapierre/go-ksef-client/actions/workflows/go.yml/badge.svg)](https://github.com/alapierre/go-ksef-client/actions/workflows/go.yml)
[![Latest release](https://img.shields.io/github/v/release/alapierre/go-ksef-client)](https://github.com/alapierre/go-ksef-client/releases/latest)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENCE)
[![Go Reference](https://pkg.go.dev/badge/github.com/alapierre/go-ksef-client/ksef.svg)](https://pkg.go.dev/github.com/alapierre/go-ksef-client/ksef)

An open-source Go SDK for Poland’s National e-Invoicing System (Krajowy System
e-Faktur, KSeF), used in **over 70 commercial deployments**.

Authenticate with a KSeF token or XAdES, submit invoices individually or in
batches, and download XML or ZIP exports. The SDK handles encryption, key
rotation and automatic token refresh for multiple NIPs. Use the high-level `ksef` package
for common workflows or call the typed `ksef/api` client generated from the
official OpenAPI specification.

**Try it in action** with [go-ksef-cli](https://github.com/alapierre/go-ksef-cli).
Send XML invoices, search by date or export results to CSV from your terminal,
then [follow the Go implementation](https://github.com/alapierre/go-ksef-cli#using-the-go-client).

[Quick start](#quick-start) · [Examples](#examples) · [Guides](#features-and-guides) · [Go API reference](https://pkg.go.dev/github.com/alapierre/go-ksef-client/ksef) · [Changelog](CHANGELOG.md)

## Quick start

### Install

Use **Go 1.27 or later**. The preferred toolchain in [go.mod](go.mod) is `go1.27.5`.
Run this command inside your Go module.

```shell
go get github.com/alapierre/go-ksef-client@latest
```

### Authenticate and list invoices on TEST

Set `KSEF_NIP` to your test taxpayer identifier and `KSEF_TOKEN` to an active
**TEST** token with `InvoiceRead` permission for that NIP. In Bash, read the
token without echoing it or putting its value in your command history.

```bash
read -r -p "TEST NIP: " KSEF_NIP
read -r -s -p "TEST KSeF token: " KSEF_TOKEN
echo
export KSEF_NIP KSEF_TOKEN
```

Save the [complete example](examples/invoice-query/main.go) as `main.go` and
run `go run .` in your module. The first request triggers token authentication.
The program prints up to ten KSeF numbers for invoices issued by the seller
in the last seven days. An empty page means no invoices matched.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/alapierre/go-ksef-client/ksef"
	"github.com/alapierre/go-ksef-client/ksef/api"
)

func main() {
	nip, token := os.Getenv("KSEF_NIP"), os.Getenv("KSEF_TOKEN")
	if nip == "" || token == "" {
		log.Fatal("Set KSEF_NIP and KSEF_TOKEN for KSeF TEST")
	}

	ctx, cancel := context.WithTimeout(ksef.Context(context.Background(), nip), 90*time.Second)
	defer cancel()
	httpClient := &http.Client{Timeout: 15 * time.Second}
	auth, err := ksef.NewAuthFacade(ksef.Test, httpClient)
	if err != nil {
		log.Fatal(err)
	}
	enc, err := ksef.NewEncryptionService(ksef.Test, httpClient)
	if err != nil {
		log.Fatal(err)
	}
	provider := ksef.NewTokenProvider(auth, func(ctx context.Context) (*api.AuthenticationTokensResponse, error) {
		return ksef.WithKsefToken(ctx, auth, enc, token)
	})
	client, err := ksef.NewClient(ksef.Test, httpClient, provider, ksef.WithEncryptionService(enc))
	if err != nil {
		log.Fatal(err)
	}

	now := time.Now().UTC()
	filters := api.InvoiceQueryFilters{
		SubjectType: api.InvoiceQuerySubjectTypeSubject1, // Seller
		DateRange: api.InvoiceQueryDateRange{
			DateType: api.InvoiceQueryDateTypeIssue,
			From:     now.AddDate(0, 0, -7),
			To:       api.NewOptNilDateTime(now),
		},
	}
	page, err := client.QueryInvoicesMetadata(ctx, filters, api.InvoicesQueryMetadataPostParams{
		PageSize: api.NewOptInt32(10),
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Invoices on this page:", len(page.Invoices))
	for _, invoice := range page.Invoices {
		fmt.Println(invoice.KsefNumber)
	}
}
```

To list purchases, change `api.InvoiceQuerySubjectTypeSubject1` (seller) to `api.InvoiceQuerySubjectTypeSubject2`
(buyer). See [invoice queries](docs/invoices.md#querying-and-downloading-invoices)
for pagination and XML downloads.

## Examples

From a checkout of this repository, run these programs from the project root.
All four use the TEST environment and the variables above.

| Run | What it does |
| --- | --- |
| `go run ./examples/authentication` | [Authenticate](examples/authentication/main.go), show the access token expiry time and close the session. |
| `go run ./examples/invoice-query` | [List invoices](examples/invoice-query/main.go) using the quick start above. |
| `go run ./examples/invoice-submission` | [Send one sample FA(3) invoice](examples/invoice-submission/main.go) to TEST. Set `KSEF_BUYER_NIP` and use a token with `InvoiceWrite` permission. |
| `go run ./examples/invoice-export` | [Export invoices](examples/invoice-export/main.go) from the last seven days to a new ZIP file in the current directory. |

## Features and guides

| Task | Guide |
| --- | --- |
| Authenticate with a KSeF token or XAdES using [godss](https://github.com/alapierre/godss), issue and approve tokens, manage subunits | [Authentication](docs/authentication.md) |
| Share a client across goroutines, cache tokens per NIP, refresh automatically and persist updates | [TokenProvider](docs/token-provider.md) |
| Issue authentication and offline certificates using local keys | [Certificates](docs/certificates.md) |
| Encrypt tokens and session keys, handle public key rotation | [Encryption](docs/encryption.md) |
| Submit invoices interactively or in batches, check processing status and retrieve UPO receipts | [Invoice submission](docs/invoices.md#opening-an-interactive-session-and-sending-invoices) |
| Search, download XML, export ZIP files, manage collective identifiers and build QR verification links | [Invoices](docs/invoices.md) |
| Handle API errors, rate limits and system warnings | [Error handling](docs/error-handling.md) |

## For developers

- [SDK reference](https://pkg.go.dev/github.com/alapierre/go-ksef-client/ksef) · [Generated API reference](https://pkg.go.dev/github.com/alapierre/go-ksef-client/ksef/api) · [OpenAPI specification](openapi/openapi.json)
- [Migration guide](docs/migration-guide.md) · [TokenProvider benchmarks](docs/benchmarks.md) · [Development and code generation](docs/development.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Apache 2.0 license](LICENCE)
