# EncryptionService

EncryptionService is responsible for:
- fetching and caching KSeF public certificates,
- encryption for two distinct usages:
  - KsefTokenEncryption (auth token + timestamp),
  - SymmetricKeyEncryption (encrypting the AES key used for invoices),
- optional initialization without contacting the API (when you already have certificates/keys).

Keys are cached separately for each usage and automatically refreshed before expiration using a safety margin (refreshSkew).

Key points:
- Two independent caches: tokenPub (KsefTokenEncryption) and symKeyPub (SymmetricKeyEncryption), each with its publicKeyId.
- Automatic on-demand fetch from the API only when a key is missing or close to expiration.
- ForceRefresh() refreshes both caches (does not return keys).
- Optional preload of certificates/keys in the constructor to avoid API calls.

## Public key rotation and publicKeyId

KSeF now can publish more than one valid key at the same time. A new certificate can mean either:

- re-certification: the certificate changes, but the public key and publicKeyId stay the same,
- key rotation: a new public key is published with a new publicKeyId.

For requests where KSeF must know which public key was used for encryption, the request should include `publicKeyId`.

This affects:

- `POST /auth/ksef-token`,
- `POST /sessions/online`,
- `POST /sessions/batch`,
- `POST /invoices/exports`.

The library now selects the currently valid certificate for each usage. If more than one valid certificate exists for a usage,
it uses the one with the latest `validFrom`. When KSeF returns error `21470` ("unknown or withdrawn key"),
the high-level helpers force-refresh public certificates and retry the operation once with the newly selected key.

For token authentication (warning `ate-001`), `WithKsefTokenResult` and `WithKsefToken`
use `AuthFacade.InitWithKsefToken`. It sends the encryption key's `publicKeyId` with
each request. After `21470`, it refreshes the certificates and encrypts the token
again with the selected key, keeping the original challenge and timestamp.
If the refresh or the single retry fails, the caller receives that error.
See the [MF guide to public key rotation](https://github.com/CIRFMF/ksef-api/blob/main/bezpieczenstwo/klucze-publiczne-do-szyfrowania.md).

Recommended APIs:

- Use `WithKsefToken` or `WithKsefTokenResult` for token authentication.
- Use `AuthFacade.InitWithKsefToken` to obtain the initial response and control when to poll and redeem tokens.
- Use `OpenInteractiveSession(ctx, form, key, iv)` for online sessions.
- Use `OpenBatchSession(ctx, form, key, iv, offline, batchFile)` for batch sessions.
- Let `Client` use its default `EncryptionService`, or pass a shared/custom one with `WithEncryptionService`.
- Use `BuildEncryptionInfo` when you need to build `api.EncryptionInfo` yourself in custom code.
- Use `EncryptKsefTokenWithKeyID`, `EncryptSymmetricKeyWithKeyID`, or `GetPublicKeyWithIDFor` only for custom low-level integrations.

Lower-level APIs kept for custom integrations:

- `EncryptKsefToken` / `EncryptSymmetricKey`: return encrypted bytes only and are deprecated.
- `EncryptKsefTokenWithKeyID` / `EncryptSymmetricKeyWithKeyID`: return encrypted bytes and publicKeyId.
- `GetPublicKeyFor`: returns only the RSA key, deprecated.
- `GetPublicKeyWithIDFor`: returns the RSA key and publicKeyId.
- `AuthWithToken`: accepts optional publicKeyId; direct users should pass it and handle error `21470`.

See the [session migration guide](migration-guide.md#session-encryption)
for the previous signatures and the [authentication guide](authentication.md)
for custom polling.

## Initialization

Standard (keys fetched on demand from the API):

```go
env := ksef.Test
httpClient := &http.Client{ Timeout: 15 * time.Second }

enc, err := ksef.NewEncryptionService(env, httpClient)
if err != nil {
    // handle error
}
```

No API calls — preload with existing certs or keys

```go
enc, err := ksef.NewEncryptionService(
    env,
    httpClient,
    ksef.WithPreloadedKeys(ksef.PreloadedKeys{
        // Option A: certificates in DER Base64 form
        TokenCertBase64:     "<base64-der-token>",
        SymmetricCertBase64: "<base64-der-symmetric>",

        // Option B: ready *rsa.PublicKey instances
        // TokenRSAPub:     tokenPub,
        // SymmetricRSAPub: symPub,

        // Token encryption derives a missing ID from the public key's DER
        // SubjectPublicKeyInfo using SHA-256. Supply the symmetric key ID explicitly.
        // TokenPublicKeyID:     tokenPublicKeyID,
        // SymmetricPublicKeyID: symPublicKeyID,

        // Optional validity dates (if omitted, they’ll be read from certs)
        // TokenValidTo:     time.Time{},
        // SymmetricValidTo: time.Time{},
    }),
)
if err != nil {
    // handle error
}
```

## Encryption

Encrypt KSeF token (token + timestamp in ms), RSA-OAEP(SHA-256)

```go
encryptedToken, err := enc.EncryptKsefTokenWithKeyID(ctx, token, challenge.Timestamp)
if err != nil {
    // handle error
}

// encryptedToken.Data is the encrypted payload.
// encryptedToken.PublicKeyID must be sent as publicKeyId.
```

Encrypt the invoice symmetric key (Usage=SymmetricKeyEncryption)

```go
encryptionInfo, err := enc.BuildEncryptionInfo(ctx, aesKey, iv)
if err != nil {
    // handle error
}
```

If a required key is missing or expired, EncryptionService will fetch/refresh the proper certificate and update its cache automatically.

```go
if err := enc.ForceRefresh(ctx); err != nil {
    // handle error
}
```

After ForceRefresh, use the regular methods (EncryptKsefTokenWithKeyID, BuildEncryptionInfo, or GetPublicKeyWithIDFor). ForceRefresh itself does not return keys.

## Implementation notes

- RSA-OAEP with SHA-256 is used for all RSA encryptions.
- Each key usage has its own key and validity tracked independently.
- refreshSkew is a safety margin checked on-demand: when a key is requested and its ValidTo − now ≤ refreshSkew (default 2 minutes), the service refreshes it; there is no periodic timer.
- GetPublicKeyWithIDFor(ctx, usage) returns the current key and publicKeyId for the given usage and will fetch/cache it if needed.
- If KSeF returns error 21470, token authentication and the client session methods force-refresh public certificates and retry once with the new key.

[Back to the SDK overview](../README.md)
