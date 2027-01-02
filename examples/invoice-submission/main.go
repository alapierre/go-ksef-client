// Submit one sample FA(3) invoice to KSeF TEST. Run from the repository root.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/alapierre/go-ksef-client/examples/internal/testclient"
	"github.com/alapierre/go-ksef-client/ksef"
	"github.com/alapierre/go-ksef-client/ksef/aes"
	"github.com/alapierre/go-ksef-client/ksef/api"
	"github.com/alapierre/go-ksef-client/ksef/util"
)

func main() {
	if err := submit(); err != nil {
		log.Fatal(err)
	}
}

func submit() (err error) {
	nip, buyer := os.Getenv("KSEF_NIP"), os.Getenv("KSEF_BUYER_NIP")
	ctx, cancel := context.WithTimeout(ksef.Context(context.Background(), nip), 2*time.Minute)
	defer cancel()
	client, err := testclient.New(ctx)
	if err != nil {
		return err
	}
	if buyer == "" {
		return errors.New("set KSEF_BUYER_NIP for the sample invoice")
	}
	invoice, err := util.ReplacePlaceholdersInXML("invoice_fa_3_type.xml", map[string]any{
		"NIP": nip, "BUYER_NIP": buyer, "ISSUE_DATE": time.Now(),
	})
	if err != nil {
		return err
	}

	key, err := aes.GenerateRandom256BitsKey()
	if err != nil {
		return err
	}
	iv, err := aes.GenerateRandom16BytesIv()
	if err != nil {
		return err
	}
	form := api.FormCode{SystemCode: "FA (3)", SchemaVersion: "1-0E", Value: "FA"}
	session, err := client.OpenInteractiveSession(ctx, form, key, iv)
	if err != nil {
		return err
	}
	ref := string(session.ReferenceNumber)
	fmt.Println("Session reference:", ref)
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, closeErr := client.CloseInteractiveSession(closeCtx, ref)
		err = errors.Join(err, closeErr)
	}()

	invoiceRef, err := client.SendInvoice(ctx, ref, api.OptBool{}, invoice, key, iv)
	if err != nil {
		return err
	}
	fmt.Println("Submitted for processing:", invoiceRef)
	return nil
}
