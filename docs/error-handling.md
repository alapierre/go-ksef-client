# Handling KSeF responses

## Response metadata and API errors

Facade methods backed by KSeF operations have `WithMetadata` variants returning
`(result, ksef.ResponseMetadata, error)` (`CloseAuthSessionWithMetadata` returns
only metadata and an error). Existing methods keep their signatures and delegate
to these variants. `metadata.XSystemWarning.Get()` returns the `X-System-Warning`
value and a presence flag, including when the header is present but empty.
`AuthWaitAndRedeemWithMetadata` returns metadata from the final token redemption
response. Metadata is empty on failure.

Both JSON and `application/problem+json` errors for HTTP 400 and 429 are exposed
as `*ksef.ApiError`. `Status` is the HTTP status of the operation's response;
`Details` preserves error codes, descriptions and detail lists. `Body` contains
re-encoded JSON of the decoded error, including diagnostic fields such as
`traceId`, rather than the original wire bytes. `RetryAfter.Get()` returns seconds
and a presence flag: `(0, true)` means an explicit zero, `(0, false)` means absent.
The facade does not automatically retry rate-limited requests.

```go
result, metadata, err := client.QueryInvoicesMetadataWithMetadata(ctx, filters, params)
if err != nil {
    var apiErr *ksef.ApiError
    if errors.As(err, &apiErr) {
        log.Printf("KSeF HTTP %d: %s; details: %+v", apiErr.Status, apiErr.Message, apiErr.Details)
        if seconds, present := apiErr.RetryAfter.Get(); present {
            log.Printf("Retry-After: %d seconds", seconds)
        }
    }
    if errors.Is(err, ksef.ErrUnauthorized) {
        log.Print("KSeF authentication required")
    }
    return err
}
if warning, present := metadata.XSystemWarning.Get(); present {
    log.Printf("KSeF warning: %s", warning)
}
log.Printf("Received %d invoices", len(result.Invoices))
```

Use `errors.Is` for `ErrUnauthorized`, `ErrForbidden` and
`ErrInvoiceExportExpired`: these markers are now wrapped by `*ksef.ApiError`, so
direct equality comparisons with `err == sentinel` must be updated. `errors.As`
continues to work through caller-added wrapping. Keyed `ApiError` literals remain
compatible; positional literals must be converted to keyed literals.
The standalone `HandleAPIError` keeps status zero because an `ExceptionResponse`
alone does not carry an HTTP status; each facade operation supplies its status.

## Authentication status

Starting with v1.2.1, `AuthWaitAndRedeem` and `AuthWaitAndRedeemWithMetadata`
poll `GET /auth/rev2/{referenceNumber}` for both KSeF token and XAdES authentication.
This addresses warning `dep-001`. MF [supports the previous operation until 15 June 2027](https://github.com/CIRFMF/ksef-api/blob/main/api-changelog.md#wersja-2100).
Callers using the facade need no changes. Status `100` keeps polling at the requested
interval, and `200` triggers `POST /auth/token/redeem`. Cancel the context to stop polling.

When KSeF reports a terminal authentication failure in the polling response,
`AuthWaitAndRedeem` and `AuthWaitAndRedeemWithMetadata` return a
`*ksef.AuthStatusError`. Use `errors.As` to read the KSeF authentication
status code (`Code`), `Description` and `Details`. For status 450, `Reason()`
returns the first recognized detail as a `ksef.AuthStatusReason`, such as
`ksef.AuthReasonTokenRevoked` or `ksef.AuthReasonInvalidChallenge`. Status 425
returns `ksef.AuthReasonSessionRevoked` and covers the session and its refresh
tokens. Unrecognized failures return `ksef.AuthReasonUnknown`. An HTTP 429 during polling
or token redemption returns a `*ksef.ApiError` as shown above.

## Logging KSeF system warnings

Use `ksef.ObserveResponseHeader` to log `X-System-Warning` across SDK calls,
including calls such as `GetInvoiceByKsefNumber` and intermediate authentication
polls. Set up the transport before the first request, then pass the same
`http.Client` to `NewClient`, `NewAuthFacade` and any separately constructed
`NewEncryptionService`. This example uses the standard library's `log/slog`.

```go
httpClient := &http.Client{Timeout: 15 * time.Second}
httpClient.Transport = ksef.ObserveResponseHeader(httpClient.Transport, ksef.SystemWarningHeader,
	func(ctx context.Context, h ksef.ResponseHeader) {
		for _, warning := range h.Values {
			slog.WarnContext(ctx, "KSeF system warning", "warning", warning,
				"method", h.Method, "path", h.Path, "status", h.StatusCode)
		}
	})
```

The listener runs once per HTTP response containing the selected header, including
4xx and 5xx responses. It receives the request context, HTTP method, escaped path
without the query string, status code and canonical header name. `h.Values` is
a copy of all values in response order, including empty strings.

Callbacks run synchronously. If several requests share the client, their callbacks
can run concurrently. The SDK logs a callback panic and continues processing the response.

To also observe `Retry-After`, wrap the configured transport a second time.
Header names are case-insensitive. A nil base transport uses `http.DefaultTransport`.

```go
httpClient.Transport = ksef.ObserveResponseHeader(httpClient.Transport, "Retry-After",
	func(ctx context.Context, h ksef.ResponseHeader) {
		slog.InfoContext(ctx, "KSeF retry interval", "values", h.Values, "status", h.StatusCode)
	})
```

## Too many requests support

For KSeF operations that define HTTP 429, the facade returns a `*ksef.ApiError` with
`Status == http.StatusTooManyRequests`. Use `apiErr.RetryAfter.Get()` to check whether
KSeF supplied a delay in seconds. The application decides whether and when to retry.

If KSeF rate-limits an access token refresh, `TokenProvider.Bearer` returns the
original `*ksef.ApiError` immediately and skips full authentication. If KSeF
rate-limits an encryption certificate fetch during a request, use `errors.As`
on the returned error to read the same HTTP 429 status and any `RetryAfter` value.

A response header listener can log `Retry-After` from the same response. See
[Response metadata and API errors](#response-metadata-and-api-errors) for an example.

[Back to the SDK overview](../README.md)
