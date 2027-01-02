# TokenProvider and multi-NIP applications

`TokenProvider` implements `api.SecuritySource`. Pass it to `ksef.NewClient` once
and reuse the client across requests. It keeps access and refresh tokens in
memory per [NIP in the context](authentication.md#context-bound-nip) and uses
one mutex to coordinate access across goroutines.

On each protected request, `Bearer` looks for a valid access token, then tries
a refresh when a valid refresh token is available. If it needs a new session,
it calls the authenticator. A rate-limited refresh returns the
[HTTP 429 error](error-handling.md#too-many-requests-support) to the caller.

## Saving and restoring tokens

For a single NIP the authenticator can capture a KSeF token as in the
[invoice query example](../examples/invoice-query/main.go). For multiple NIPs,
look up the appropriate secret inside the callback using `ksef.NipFromContext(ctx)`.

TokenProvider can notify the caller when tokens are updated. This is useful when the application wants to persist the newest access token or refresh token in a database, distributed cache, or other durable storage.

```go
provider := ksef.NewTokenProvider(
	authFacade,
	func(ctx context.Context) (*api.AuthenticationTokensResponse, error) {
		return ksef.WithKsefToken(ctx, authFacade, encryptor, token)
	},
	ksef.WithTokenUpdateCallback(func(ctx context.Context, update ksef.TokenUpdate) error {
		// Save update.AccessToken and update.RefreshToken for update.NIP.
		// update.AccessTokenChanged/update.RefreshTokenChanged show which value changed.
		return nil
	}),
)
```

If the callback returns an error, `Bearer` returns that error to the caller. The callback is invoked after TokenProvider updates its in-memory cache.

When starting a new process, load the saved tokens from secure storage
and seed the cache for the same NIP. If the stored values came from a
`TokenUpdate`, both already have type `api.TokenInfo`.

```go
if err := provider.SeedTokens(ctx, update.AccessToken, update.RefreshToken); err != nil {
    return err
}
```

See [token type conversions](migration-guide.md#migrating-token-handling)
for values from an authentication response and [benchmarks](benchmarks.md)
for concurrency measurements.

[Back to the SDK overview](../README.md)
