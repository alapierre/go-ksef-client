# Changelog

## v1.2.1

- Token and XAdES authentication now poll `GET /auth/rev2/{referenceNumber}`
  through the existing OpenAPI client (`dep-001`). Polling intervals, cancellation,
  `AuthStatusError` and metadata from token redemption remain unchanged.
- `AuthFacade.InitWithKsefToken` sends `publicKeyId` and handles key rotation
  for `WithKsefTokenResult` and `WithKsefToken` (`ate-001`). On KSeF error `21470`,
  it refreshes the certificates, re-encrypts the token for the same challenge
  and retries once. A failed refresh or retry returns its own error.
- Token encryption now derives `publicKeyId` when a preloaded RSA key or certificate
  has no explicit identifier.

Existing public SDK signatures are unchanged. See the [MF API changelog](https://github.com/CIRFMF/ksef-api/blob/main/api-changelog.md)
and [public key rotation guide](https://github.com/CIRFMF/ksef-api/blob/main/bezpieczenstwo/klucze-publiczne-do-szyfrowania.md).
