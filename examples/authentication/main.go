// Authenticate once against KSeF TEST, then close the authentication session.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/alapierre/go-ksef-client/ksef"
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

	tokens, err := ksef.WithKsefToken(ctx, auth, enc, token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Authenticated. Access token expires at", tokens.AccessToken.ValidUntil)
	if err := auth.CloseAuthSession(ctx, tokens.AccessToken.Token); err != nil {
		log.Fatal(err)
	}
}
