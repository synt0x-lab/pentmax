# API contracts

Spec-first OpenAPI 3.1 documents, one per API surface:

| File | Surface | Consumers |
|---|---|---|
| `internal.openapi.yaml` | `/api/internal/` | Internal SPA, later the `pentmax` CLI |
| `portal.openapi.yaml` | `/api/portal/` | Client portal SPA |

Rules:

- Change the spec first, then regenerate code. Generated code is never edited
  by hand.
- Request body schemas set `additionalProperties: false`.
- The two documents never reference each other.

Code generation:

- **TypeScript**: `task gen:api` runs `openapi-typescript`
  into `web/src/internal/api/schema.gen.ts` and
  `web/src/portal/api/schema.gen.ts` (committed); `task lint` fails if they
  are out of date. Clients are thin `openapi-fetch` wrappers.
- **Go server**: `task gen:go-api` runs `oapi-codegen` with
  `internal.oapi-codegen.yaml` / `portal.oapi-codegen.yaml` (models +
  `std-http-server`, no strict server) into
  `internal/api/{internalapi,portalapi}` (committed). `task lint` fails if
  they are out of date.
- Every generated route needs an entry in the policy map in
  `internal/server/api.go`, otherwise the server panics at startup. A new
  endpoint is therefore always a change in three places: spec, policy and
  handler (plus tests).
- Request bodies are decoded strictly (unknown fields and trailing data are
  rejected). Schema constraints (lengths, enums) are also checked in the
  handler, because there is no runtime spec validation. Keep both in sync.
- IDs (in bodies and path parameters) are `type: string, format: uuid` with
  `x-go-type: id.ID` and `x-go-type-import`, so Go code gets our UUIDv7 type
  and clients see a UUID. Path parameters are bound by
  `oapi-codegen/runtime`; a malformed one yields the standard `400` problem
  via `invalidParam`, after the access policy.
- Where clients must react to an error, the problem carries a stable `code`
  (e.g. `reauthentication_required`, `password_policy` with `violations`,
  `last_admin`). Codes are part of the contract: document them in the
  response description and never change their meaning.
- Routes accepting partial sessions (`InternalSession`/`PortalSession`
  policies) are pinned by an allowlist test; adding one is a security
  review item.
