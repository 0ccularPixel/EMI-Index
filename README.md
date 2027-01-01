# EMI Index API

Cloudflare Worker backend for Even More Indexes. It is designed to serve the EMI website and the Geode mod using a Geode-compatible `/v1` API.

## Services

- Cloudflare Workers: API and GitHub OAuth callback.
- D1: users, mods, versions, submissions, scan results and moderation audit log.
- R2: validated `.geode` package archive storage.
- GitHub OAuth: sign-in for all submitters. No repository-ownership check is performed.
- VirusTotal: package scanning. Pending, unavailable and inconclusive scans are never treated as clean when `VT_REQUIRED=true`.

The package's own `mod.json` determines the mod ID, name, version, description and developer credits. The GitHub account that submits the package is stored separately as the submitter.

## Required Cloudflare setup

1. Create a D1 database named `emi-index`.
2. Create an R2 bucket named `emi-index-packages`.
3. Put the D1 database ID into `wrangler.toml`.
4. Apply `schema.sql` using `npm run db:remote`.
5. Create a GitHub OAuth App. Set its callback URL to the value of `GITHUB_REDIRECT_URI`.
6. Configure the Worker secrets:
   - `GITHUB_CLIENT_ID`
   - `GITHUB_CLIENT_SECRET`
   - `SESSION_SECRET` (long random value)
   - `VIRUSTOTAL_API_KEY`
   - `ADMIN_GITHUB_IDS` (comma-separated numeric GitHub account IDs for the index owner/admin)
7. Set `APP_ORIGIN` to the Pages website origin and deploy with `npm run deploy`.

The Worker cannot be deployed until the Cloudflare account-specific D1 ID, OAuth credentials and API secrets are configured. Keep all secrets in Worker secrets; never put them in frontend JavaScript.

## Routes

### Authentication
- `GET /auth/github` — begin GitHub OAuth.
- `GET /auth/github/callback` — OAuth callback and secure session cookie.
- `GET /auth/me` — current session and admin capability.
- `POST /auth/logout` — clear session.

### Geode-compatible public API
- `GET /v1/mods` — paginated accepted mods; supports `page`, `per_page`/`limit`, `query`, `tags`, `developer`, and `status=pending`.
- `GET /v1/mods/:id`
- `GET /v1/mods/:id/versions`
- `GET /v1/mods/:id/logo`
- `GET /v1/detailed-tags`
- `GET /v1/developers`
- `GET /v1/stats`
- `GET /v1/mods/updates`

### Portal API
- `POST /api/submissions` — submit `{ "download_url": "https://github.com/.../releases/download/.../file.geode" }`.
- `GET /api/my/submissions` — submission history for the signed-in submitter.
- `GET /api/mods` — mods/versions submitted by the signed-in account.
- `GET /api/admin/submissions` — admin queue.
- `PATCH /api/admin/versions/:versionId` — set status to accepted, rejected, unlisted or pending.
- `PATCH /api/admin/mods/:modId` — edit mod metadata, developer credits, tags, featured/hidden state.
- `DELETE /api/admin/mods/:modId` — hide a mod.
- `GET /api/admin/audit` — moderation audit history.

## Security and publishing behavior

Submissions are downloaded from GitHub Release asset URLs, size-limited, parsed as ZIP archives, checked for required metadata, SHA-256 hashed and uploaded to R2. VirusTotal analysis is recorded with the submission. A completed scan with zero malicious and suspicious detections can publish automatically. All other outcomes remain pending when scanning is required. Admin review is still available.

This is an initial deployable backend foundation. Before public launch, complete end-to-end testing against the current Geode client request set, configure rate limiting/abuse protection, and verify VirusTotal file-size and quota behavior for your account.
