package ksef

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/alapierre/go-ksef-client/ksef/api"
	"github.com/stretchr/testify/require"
)

const internalTestID = "1111111111-12345"

func TestInternalIDWrites(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		call             func(*Client, context.Context, string, string) error
	}{
		{"create", "/v2/internal-ids", `{"id":"` + internalTestID + `","name":"Łódź"}`, (*Client).CreateInternalID},
		{"update", "/v2/internal-ids/" + internalTestID, `{"name":"Łódź"}`, (*Client).UpdateInternalID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(r *http.Request) (*http.Response, error) {
				require.Equal(t, http.MethodPost, r.Method)
				require.Equal(t, tc.path, r.URL.RequestURI())
				require.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
				body, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				assertJSONEqual(t, tc.body, body)
				return testJSONResponse(http.StatusNoContent, "", ""), nil
			})
			require.NoError(t, tc.call(client, context.Background(), internalTestID, "Łódź"))
		})
	}
}

func TestQueryInternalIDsPagination(t *testing.T) {
	requests := 0
	client := newTestClient(t, func(r *http.Request) (*http.Response, error) {
		requests++
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/v2/internal-ids/query", r.URL.Path)
		require.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assertJSONEqual(t, `{"id":"`+internalTestID+`","name":"Sales"}`, body)
		if requests == 1 {
			require.Empty(t, r.URL.RawQuery)
			require.Empty(t, r.Header.Values("X-Continuation-Token"))
			return testJSONResponse(http.StatusOK, "application/json", `{"internalIds":[{"id":"`+internalTestID+`","name":"Sales","dateCreated":"2026-12-01T10:00:00Z"}],"continuationToken":"next-page"}`), nil
		}
		require.Equal(t, "25", r.URL.Query().Get("pageSize"))
		require.Equal(t, "next-page", r.Header.Get("X-Continuation-Token"))
		return testJSONResponse(http.StatusOK, "application/json", `{"internalIds":[],"continuationToken":""}`), nil
	})
	filters := api.QueryInternalIdsRequest{ID: api.NewOptNilString(internalTestID), Name: api.NewOptNilString("Sales")}
	page, err := client.QueryInternalIDs(context.Background(), filters, api.OptString{}, api.OptInt32{})
	require.NoError(t, err)
	require.Equal(t, []api.InternalId{{ID: internalTestID, Name: "Sales", DateCreated: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}}, page.InternalIds)
	require.Equal(t, "next-page", page.ContinuationToken)
	last, err := client.QueryInternalIDs(context.Background(), filters, api.NewOptString(page.ContinuationToken), api.NewOptInt32(25))
	require.NoError(t, err)
	require.Empty(t, last.InternalIds)
	require.Empty(t, last.ContinuationToken)
	require.Equal(t, 2, requests)
}
