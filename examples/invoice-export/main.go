// Export seller invoices from KSeF TEST into a new ZIP file.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/alapierre/go-ksef-client/examples/internal/testclient"
	"github.com/alapierre/go-ksef-client/ksef"
	"github.com/alapierre/go-ksef-client/ksef/api"
)

func main() {
	if err := exportInvoices(); err != nil {
		log.Fatal(err)
	}
}

func exportInvoices() error {
	ctx, cancel := context.WithTimeout(ksef.Context(context.Background(), os.Getenv("KSEF_NIP")), 5*time.Minute)
	defer cancel()
	client, err := testclient.New(ctx)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	filters := api.InvoiceQueryFilters{
		SubjectType: api.InvoiceQuerySubjectTypeSubject1,
		DateRange: api.InvoiceQueryDateRange{
			DateType: api.InvoiceQueryDateTypePermanentStorage,
			From:     now.AddDate(0, 0, -7),
			To:       api.NewOptNilDateTime(now),
		},
	}
	export, err := client.StartInvoiceExportWithGeneratedKey(ctx, filters, api.OptBool{})
	if err != nil {
		return err
	}

	for {
		status, err := client.InvoiceExportStatus(ctx, export.ReferenceNumber)
		if err != nil {
			return err
		}
		switch status.Status.Code {
		case 100:
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
		case 200:
			return download(ctx, client, export, status)
		default:
			return fmt.Errorf("export failed (%d): %s", status.Status.Code, status.Status.Description)
		}
	}
}

func download(ctx context.Context, client *ksef.Client, export *ksef.InvoiceExport, status *api.InvoiceExportStatusResponse) error {
	file, err := os.CreateTemp(".", "ksef-test-*.zip")
	if err != nil {
		return err
	}
	result, err := client.DownloadInvoiceExport(ctx, status, export.Key, export.IV, file)
	closeErr := file.Close()
	if err != nil || closeErr != nil || result.BytesWritten == 0 {
		os.Remove(file.Name())
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		fmt.Println("No invoices to download.")
		return nil
	}
	fmt.Printf("%s: %d invoices, truncated: %t\n", file.Name(), result.InvoiceCount, result.IsTruncated)
	return nil
}
