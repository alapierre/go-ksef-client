# Development

[![Sonarcloud Status](https://sonarcloud.io/api/project_badges/measure?project=alapierre_go-ksef-client&metric=alert_status)](https://sonarcloud.io/dashboard?id=alapierre_go-ksef-client)
[![Go Report Card](https://goreportcard.com/badge/github.com/alapierre/go-ksef-client)](https://goreportcard.com/report/github.com/alapierre/go-ksef-client)
[![Renovate enabled](https://img.shields.io/badge/renovate-enabled-brightgreen.svg)](https://renovatebot.com/)

Use the toolchain in [go.mod](../go.mod). From the repository root, run

```shell
go build -mod=readonly ./...
go test -mod=readonly ./...
go vet ./...
```

The [Go workflow](../.github/workflows/go.yml) builds the
[examples](../README.md#examples) as part of `./...`. Building the examples
does not send requests to KSeF. Integration tests that require credentials
skip when the relevant environment variables or local keys are missing.

## Release notes

Add a section to [CHANGELOG.md](../CHANGELOG.md) with a heading matching the tag,
for example `## v1.2.1`. The [release workflow](../.github/workflows/release.yml)
includes the text up to the next version heading before GitHub’s generated notes.
Use third-level headings for subsections. If there is no matching entry, the workflow
warns and uses the generated notes alone.

## Regenerating the client from OpenAPI

Update [openapi/openapi.json](../openapi/openapi.json), then run from the repository root:

```shell
go generate ./...
```

`make gen` runs the same command. The directives in [generate.go](../generate.go) execute two steps in order:

1. Generate the client in `ksef/api` using the ogen version declared in `go.mod` and the configuration in `ogen.yml`.
2. Run [tools/fix-byte-validation.go](../tools/fix-byte-validation.go) to correct Base64 length validation and decode invoice/UPO hash headers, as described in [Client validation](#client-validation).

Running ogen directly skips the second step. If you do so, run `go run tools/fix-byte-validation.go` afterwards. Keep the Base64 length constraints in OpenAPI; do not remove them or replace them with decoded-byte lengths. The correction is safe to run repeatedly and stops with an error if it cannot recognize a targeted validator after a generator update.

The current generated JSON decoders already skip unknown fields with `d.Skip()`. The previous manual replacement of `unexpected field` errors is no longer needed.

The handwritten aliases in `ksef/api/compat.go` survive generation, but they may need updating when ogen changes model names. Review generated changes for compatibility with both the facade and consuming applications, then run:

```shell
go test ./...
go vet ./...
```

## Client validation

Ogen currently validates `format: byte` string lengths against decoded bytes ([ogen-go/ogen#1570](https://github.com/ogen-go/ogen/issues/1570)). OpenAPI defines these limits for the Base64 text instead.

`go generate ./...` runs `tools/fix-byte-validation.go` after ogen to correct validation of SHA-256 hashes and `publicKeyId` fields. The fix validates the Base64 representation while keeping raw `[]byte` values in Go. Do not Base64-encode these fields yourself or change the limits in OpenAPI. The same script also decodes the Base64 `x-ms-meta-hash` response header for invoice and UPO downloads before validation. The returned `Sha256HashBase64` remains raw `[]byte`, consistent with JSON hash fields; use `base64.StdEncoding.EncodeToString` when forwarding it as an HTTP header. Previously a valid 44-character header failed with `len 60 greater than maximum 44`. The post-processing step fails if a targeted validator or header decoder changes, so the workaround can be reviewed on generator upgrades.

For changes to generated model names, constructors and response types, see [Backward compatibility after the OpenAPI update](migration-guide.md#backward-compatibility-after-the-openapi-update).

[Back to the SDK overview](../README.md)
