# Migration guide

## Backward compatibility after the OpenAPI update

With OpenAPI 2.11.0, callers of the generated `CertificatesEnrollmentsDataGet` method
must pass a second argument. Use `api.CertificatesEnrollmentsDataGetParams{}` for
the previous behavior. To scope the CSR data to a context, set `ContextIdentifierType`
and `ContextIdentifierValue`. The response can now include `OrganizationalUnitName`.
Certificate queries also accept the two context filters, and certificate list entries
can include their `ContextIdentifier`.

**The update that adds collective identifiers is not fully source-compatible with the previous generated client.** The four new collective identifier methods are additive, but the accompanying OpenAPI and ogen update changes existing models in `ksef/api`.

Existing high-level method signatures in `Client`, `AuthFacade` and `TokenProvider` have been retained. However, these methods expose generated models, so application code using their fields, constructors or return values may still require changes. [ksef/api/compat.go](../ksef/api/compat.go) preserves selected names such as `TokenInfo`, `FormCode`, `EncryptionInfo` and `InvoiceQueryFilters`; it is not a complete compatibility layer for the previous `api` package.

### Migrating token handling

Previously, access and refresh tokens both used `api.TokenInfo`. The generated authentication response now uses separate types. For example, this previous call no longer compiles:

```go
err := provider.SeedTokens(ctx, tokens.GetAccessToken(), tokens.GetRefreshToken())
```

Convert the refresh token when passing it to `SeedTokens`:

```go
err := provider.SeedTokens(ctx, tokens.GetAccessToken(), api.TokenInfo(tokens.GetRefreshToken()))
```

When constructing an authentication response from an `api.TokenInfo`, the conversion goes in the other direction:

```go
response.SetRefreshToken(api.AuthenticationTokensResponseRefreshToken(refreshToken))
```

### Migrating filter constructors

Some optional wrapper types and constructors were renamed and are not restored by the compatibility aliases. Examples:

| Previous name | Current name |
| --- | --- |
| `api.NewOptNilInvoiceQueryAmount` | `api.NewOptNilInvoicesQueryMetadataPostReqAmount` |
| `api.OptNilInvoiceQueryAmount` | `api.OptNilInvoicesQueryMetadataPostReqAmount` |
| `api.NewOptNilInvoiceQueryBuyerIdentifier` | `api.NewOptNilInvoicesQueryMetadataPostReqBuyerIdentifier` |
| `api.OptNilInvoiceQueryBuyerIdentifier` | `api.OptNilInvoicesQueryMetadataPostReqBuyerIdentifier` |
| `api.NewOptInvoiceQueryFilters` | `api.NewOptInvoicesQueryMetadataPostReq` |

The retained `api.InvoiceQueryAmount` alias can be passed to the new constructor:

```go
filters.Amount = api.NewOptNilInvoicesQueryMetadataPostReqAmount(amount)
```

### Generated responses and toolchain

Successful low-level responses can now be wrapped in `...ResponseHeaders` types. For example, a type switch on the result of `api.Client.SessionsOnlinePost` must handle `*api.OpenOnlineSessionResponseHeaders` and read its `Response` field. The high-level `Client.OpenInteractiveSession` already unwraps this response and still returns `*api.OpenOnlineSessionResponse`.

The module now requires **Go 1.27**, up from Go 1.26, and specifies `go1.27.5` as its preferred toolchain.

These examples are not an exhaustive list of changes in the generated package. Rebuild and test consuming applications when upgrading, including code that constructs models or implements authentication callbacks. Passing this repository's tests does not establish source compatibility for downstream applications.

## Session encryption

Since v0.8.0, `Client` session-opening methods accept the raw AES key and IV so the client can re-encrypt the symmetric key after refreshing KSeF public certificates.

Opening an online session before v0.8.0

```go
encryptedKey, err := encryptor.EncryptSymmetricKey(ctx, key)
if err != nil {
    // handle error
}

enc := api.EncryptionInfo{
    EncryptedSymmetricKey: encryptedKey,
    InitializationVector:  iv,
}

session, err := client.OpenInteractiveSession(ctx, form, enc)
```

Recommended:

```go
session, err := client.OpenInteractiveSession(ctx, form, key, iv)
```

`Client.OpenInteractiveSession` now:

- encrypts the symmetric key,
- fills `EncryptionInfo.PublicKeyId`,
- calls `POST /sessions/online`,
- on KSeF error `21470`, refreshes public certificates and retries once.

By default, `NewClient` creates an `EncryptionService` internally:

```go
client, err := ksef.NewClient(env, httpClient, provider)
```

If you already have an encryptor, for example because token authentication uses the same instance or you preload keys, pass it to the client:

```go
encryptor, err := ksef.NewEncryptionService(env, httpClient)
if err != nil {
    // handle error
}

client, err := ksef.NewClient(
    env,
    httpClient,
    provider,
    ksef.WithEncryptionService(encryptor),
)
```

Opening a batch session before v0.8.0

```go
encryptedKey, err := encryptor.EncryptSymmetricKey(ctx, batchResult.AESKey)
if err != nil {
    // handle error
}

enc := api.EncryptionInfo{
    EncryptedSymmetricKey: encryptedKey,
    InitializationVector:  batchResult.IV,
}

openResp, err := client.OpenBatchSession(ctx, form, enc, offline, batchFile)
```

Recommended:

```go
openResp, err := client.OpenBatchSession(
    ctx,
    form,
    batchResult.AESKey,
    batchResult.IV,
    offline,
    batchFile,
)
```

Token authentication follows the same key rotation policy.
See [authentication with a KSeF token](authentication.md#authentication-with-a-ksef-token)
for `WithKsefToken` and `InitWithKsefToken`.

[Back to the SDK overview](../README.md)
