# TAS developer guide

## REST API stability

For every new REST endpoint that belongs to an experimental feature, use a
path **without a standalone `/v<number>` segment**. For example, `/alphav1/...`,
`/betav1/...`, and `/experimental/...` are all valid; `/experimental/v1/...`
is not. Link the endpoint to its feature and state its status (for example,
Alpha, Beta, or Experimental) in the endpoint documentation and OpenAPI
specification.

Reserve standalone version segments such as `/v0` and `/v1` for new stable
APIs. Add each API and its compatibility guarantee to the
[table of REST API compatibility](COMPATIBILITY.md#rest-api-versions).
For legacy and operational reasons, `/version` and `/management/status` are
unversioned but stable; they are not precedent to add other stable APIs
without version segments.

## KBM plugin error handling

KBM plugins should raise the shared `tas.exceptions.KBMUnavailableError` when
the backend is temporarily unavailable, and `tas.exceptions.KBMResponseError`
when the backend returns a malformed or invalid response. The API route owns
HTTP translation: unavailable backends become HTTP 503 responses with a
`Retry-After` header, and invalid backend responses become HTTP 502 responses.
Plugins must keep diagnostic details such as key identifiers, timeout values,
and pool sizes in server logs rather than including them in client responses.

Plugins written against the old exception-extension contract that exported
`KBM_UNAVAILABLE_EXCEPTION` or `KBM_RESPONSE_EXCEPTION` must be updated to raise
the shared exception classes directly; the old export names are no longer read
by TAS and will be ignored.