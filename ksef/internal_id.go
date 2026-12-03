package ksef

import (
	"context"
	"net/http"

	"github.com/alapierre/go-ksef-client/ksef/api"
)

// CreateInternalID registers a subunit under the current NIP using the supplied ID and name.
func (c *Client) CreateInternalID(ctx context.Context, id, name string) error {
	_, err := c.CreateInternalIDWithMetadata(ctx, id, name)
	return err
}

// CreateInternalIDWithMetadata is CreateInternalID with successful response headers.
func (c *Client) CreateInternalIDWithMetadata(ctx context.Context, id, name string) (ResponseMetadata, error) {
	req := api.InternalIdsPostReq{ID: id, Name: name}
	res, err := c.raw.InternalIdsPost(ctx, api.NewOptInternalIdsPostReq(req))
	if err != nil {
		return ResponseMetadata{}, err
	}
	switch v := res.(type) {
	case *api.InternalIdsPostNoContent:
		return responseMetadata(v), nil
	default:
		return ResponseMetadata{}, responseAPIError(v, http.StatusBadRequest)
	}
}

// UpdateInternalID changes the subunit name associated with an internal ID.
func (c *Client) UpdateInternalID(ctx context.Context, id, name string) error {
	_, err := c.UpdateInternalIDWithMetadata(ctx, id, name)
	return err
}

// UpdateInternalIDWithMetadata is UpdateInternalID with successful response headers.
func (c *Client) UpdateInternalIDWithMetadata(ctx context.Context, id, name string) (ResponseMetadata, error) {
	req := api.NewOptInternalIdsInternalIdPostReq(api.InternalIdsInternalIdPostReq{Name: name})
	res, err := c.raw.InternalIdsInternalIdPost(ctx, req, api.InternalIdsInternalIdPostParams{InternalId: id})
	if err != nil {
		return ResponseMetadata{}, err
	}
	switch v := res.(type) {
	case *api.InternalIdsInternalIdPostNoContent:
		return responseMetadata(v), nil
	default:
		return ResponseMetadata{}, responseAPIError(v, http.StatusBadRequest)
	}
}

// QueryInternalIDs returns one page of subunits in the current NIP context.
// Pass an empty filter to list all subunits. An empty continuation token in the response ends pagination.
func (c *Client) QueryInternalIDs(ctx context.Context, filters api.QueryInternalIdsRequest, continuationToken api.OptString, pageSize api.OptInt32) (*api.QueryInternalIdsResponse, error) {
	result, _, err := c.QueryInternalIDsWithMetadata(ctx, filters, continuationToken, pageSize)
	return result, err
}

// QueryInternalIDsWithMetadata is QueryInternalIDs with successful response headers.
func (c *Client) QueryInternalIDsWithMetadata(ctx context.Context, filters api.QueryInternalIdsRequest, continuationToken api.OptString, pageSize api.OptInt32) (*api.QueryInternalIdsResponse, ResponseMetadata, error) {
	params := api.InternalIdsQueryPostParams{XContinuationToken: continuationToken, PageSize: pageSize}
	res, err := c.raw.InternalIdsQueryPost(ctx, api.NewOptQueryInternalIdsRequest(filters), params)
	if err != nil {
		return nil, ResponseMetadata{}, err
	}
	switch v := res.(type) {
	case *api.QueryInternalIdsResponseHeaders:
		return &v.Response, responseMetadata(v), nil
	default:
		return nil, ResponseMetadata{}, responseAPIError(v, http.StatusBadRequest)
	}
}
