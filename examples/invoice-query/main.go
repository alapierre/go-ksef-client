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
