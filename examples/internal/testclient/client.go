// Package testclient shares TEST credentials and client setup between invoice examples.
package testclient

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/alapierre/go-ksef-client/ksef"
	"github.com/alapierre/go-ksef-client/ksef/api"
)

func New(ctx context.Context) (*ksef.Client, error) {
	nip, _ := ksef.NipFromContext(ctx)
	token := os.Getenv("KSEF_TOKEN")
	if nip == "" || token == "" {
		return nil, errors.New("set KSEF_NIP and KSEF_TOKEN for KSeF TEST")
	}
	httpClient := &http.Client{Timeout: 30 * time.Second}
	auth, err := ksef.NewAuthFacade(ksef.Test, httpClient)
	if err != nil {
		return nil, err
	}
	enc, err := ksef.NewEncryptionService(ksef.Test, httpClient)
	if err != nil {
		return nil, err
	}
	provider := ksef.NewTokenProvider(auth, func(ctx context.Context) (*api.AuthenticationTokensResponse, error) {
		return ksef.WithKsefToken(ctx, auth, enc, token)
	})
	return ksef.NewClient(ksef.Test, httpClient, provider, ksef.WithEncryptionService(enc))
}
