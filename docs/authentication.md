# Authentication

Use a KSeF token for the [standalone login example](../examples/authentication/main.go)
or sign an authentication request with XAdES. Both flows use the same status polling
and token redemption methods. The [quick start](../README.md#quick-start) shows how
to authenticate on the first invoice request.

## Context-bound NIP

The SDK reads the taxpayer identifier (NIP) from `context.Context`. Set it at the
request boundary and derive timeouts and child contexts from that context. This keeps
each request associated with its taxpayer when multiple goroutines share a client.

```go
ctx := ksef.Context(parent, nip)
ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
defer cancel()
```

Read the value with `nip, ok := ksef.NipFromContext(ctx)`. Token authentication
and `TokenProvider` return `ksef.ErrNoNip` for a missing or empty NIP.
Validate the identifier before putting it into the context if your application
requires strict input checks.

## Authentication with a KSeF token

Run `go run ./examples/authentication` from the repository root with `KSEF_NIP`
and `KSEF_TOKEN` set for TEST. It prints the expiry time and closes the session.
Keep access tokens, refresh tokens and the original KSeF token out of logs.

`WithKsefToken` retrieves a challenge, encrypts the token and timestamp,
starts authentication, polls once per second for up to 60 seconds and redeems
the authentication token. Use `WithKsefTokenResult` to keep the reference number
as well. Both use [automatic key rotation](encryption.md#public-key-rotation-and-publickeyid).

To control the polling interval and read headers from the final response,
use the same `auth`, `enc` and `ctx` as in the standalone example.

```go
challenge, err := auth.GetChallenge(ctx)
if err != nil {
    return err
}
initResp, err := auth.InitWithKsefToken(ctx, enc, challenge, token)
if err != nil {
    return err
}
tokens, metadata, err := auth.AuthWaitAndRedeemWithMetadata(ctx, initResp, time.Second)
if err != nil {
    return err
}
```

### Refreshing and closing a session

A long-running client can use [TokenProvider](token-provider.md) for automatic refresh.
To refresh manually, pass the refresh token to `RefreshToken`. Close the session
after the last request to revoke further refreshes. Access tokens remain valid
until their expiry time.

```go
access, err := auth.RefreshToken(ctx, tokens.RefreshToken.Token)
if err != nil {
    return err
}
return auth.CloseAuthSession(ctx, access.Token)
```

## XAdES authentication

The [sig package](https://pkg.go.dev/github.com/alapierre/go-ksef-client/ksef/sig)
uses [godss](https://github.com/alapierre/godss) to sign the XML challenge.
It supports KSeF certificates, qualified electronic signatures and qualified seals.
For a local encrypted PKCS#8 key and its matching certificate, use the
`github.com/alapierre/godss/keystore` package. Supply the password from your secret store.

```go
signer, err := keystore.NewX509KeyStoreSigner(keyPath, certPath,
    keystore.WithPrivateKeyPassword(password))
if err != nil {
    return err
}
defer signer.Close()
result, err := sig.WithXades(ctx, auth, signer)
if err != nil {
    return err
}
// result.ReferenceNumber identifies the operation. Store result.Tokens securely.
```

See [certificate issuance](certificates.md) and [authentication status errors](error-handling.md#authentication-status).

## Managing KSeF tokens

`GetKsefTokenLimits(ctx)` returns `Limit` (the maximum token count for the current context)
and `Remaining` (how many more tokens can be generated). Tokens in the `Active`,
`NotYetActive`, `Pending` and `AwaitingApproval` states count toward the limit.
Reading it requires `CredentialsRead` or `CredentialsManage`.

`GenerateKsefToken` calls `POST /tokens/rev2` using the authenticated client.
`ValidFrom` and `ValidTo` are independently optional. KSeF defaults the start to
the time of the request and the end to 90 days after the start. The start may be
up to 60 days in the future and the validity period may be up to 365 days.

```go
issued, err := client.GenerateKsefToken(ctx, api.TokensRev2PostReq{
    Description: "Invoice reader",
    Permissions: []api.TokenPermissionType{api.TokenPermissionTypeInvoiceRead},
    ValidTo:     api.NewOptNilDateTime(time.Now().UTC().AddDate(0, 3, 0)),
})
if err != nil {
    return err
}
// Save issued.Token securely with issued.ReferenceNumber before any further
// API calls. KSeF returns the secret only once.
```

If the token contains an expiry day, `issued.ExpiryDate` points to that day
at midnight UTC. Use `issued.ExpiryDate.Format(time.DateOnly)` to display it
as YYYY-MM-DD. The field is nil when the day is unavailable.

For a token obtained elsewhere, including through the legacy endpoint,
`date, ok := ksef.ParseKsefTokenExpiryDate(token)` reads the same calendar date
offline. To persist the exact expiry time or check approval, query by reference.
If the status request fails, retry that request using the saved reference.

```go
details, err := client.GetKsefTokenStatus(ctx, referenceNumber)
if err != nil {
    return err
}
// Persist details.ValidFrom, details.ValidTo and details.Status.Code.
// Only api.TokenStatusRev2CodeActive allows authentication.
```

Tokens generated in a KSeF-token-authenticated session require approval within
24 hours of entering `AwaitingApproval`. An authorized approver uses a client
authenticated through XAdES or Węzeł Krajowy:

```go
if err := approverClient.ApproveKsefToken(ctx, referenceNumber); err != nil {
    return err
}
```

After approval, the status is `Active` or `NotYetActive` for a future start.
`ApprovalExpired` requires issuing a new token. Each operation also provides a
`WithMetadata` variant for reading successful response headers.

The [MF rollout schedule](https://github.com/CIRFMF/ksef-api/blob/main/api-changelog.md)
lists 25 November 2026 for TEST, 30 December 2026 for DEMO and 1 January 2027 for PROD.
The legacy `api.Client.TokensPost` operation is available to low-level callers.
Use `GetKsefTokenStatus` for approval checks because the legacy status operation
reports `AwaitingApproval` and `NotYetActive` as `Active`.

## Managing internal identifiers

Use an authenticated NIP context with the `Owner` or `SubunitManage` permission.
`CreateInternalID(ctx, id, name)` registers a subunit using the current NIP,
a hyphen and a five-digit suffix. `UpdateInternalID(ctx, id, name)` changes its name.
Both methods return an error if KSeF rejects the request.

`QueryInternalIDs` accepts optional ID and name filters. An empty
`api.QueryInternalIdsRequest{}` lists all subunits in the context. KSeF accepts
page sizes from 10 to 100 and defaults to 10. Pass the returned continuation token
with the same filters to read the next page.

```go
filters := api.QueryInternalIdsRequest{Name: api.NewOptNilString("Sales")}
var cursor api.OptString
for {
    page, err := client.QueryInternalIDs(ctx, filters, cursor, api.OptInt32{})
    if err != nil {
        return err
    }
    for _, unit := range page.InternalIds {
        fmt.Println(unit.ID, unit.Name, unit.DateCreated)
    }
    if page.ContinuationToken == "" {
        break
    }
    cursor.SetTo(page.ContinuationToken)
}
```

Each method also has a `WithMetadata` variant that exposes the `X-System-Warning` header.

[Back to the SDK overview](../README.md)
