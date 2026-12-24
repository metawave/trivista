# Uploads only with upload tokens of service accounts

Uploads authenticate only with upload tokens, and every upload token belongs to a service account. A service account belongs to an owner, a user or a group (ADR 0019), and exists only in Trivista, not in the identity provider, because uploaders can be external: pipelines, reporters, other organizations' CI. Personal uploads use a service account owned by the user; there is one kind of token.

An upload token only allows uploads of SBOMs, scans and environment reports. Reading needs a signed-in user, so a token leaked from CI makes no data readable. The token is shown once in plain text when it is created and stored only as a SHA-256 digest. It has a mandatory expiry date at most `UPLOAD_TOKEN_MAX_LIFETIME_DAYS` (default 365) days after its creation, works through that date, and can be revoked at any time; revoking deletes it, and deleting a service account revokes its tokens. The token list of a service account shows who created each token, when it expires and when it was last used, so that orphaned tokens can be found.

The managers of an owner (ADR 0019) create and delete its service accounts and create and revoke their tokens. A user creates a service account for themselves or for one of their groups, never for another group.

CI names the product (and the repo) with every upload. The name is looked up in the namespace of the owner of the token's service account, and a name not known there creates the product at that owner (ADR 0012). A token therefore never writes into a product of another owner. Parallel first uploads of a product race for its name; the unique index on owner and name lets one of them create it and the others find it.

## Considered Options

- Service users in the identity provider: rejected, external uploaders cannot be represented there.
- Personal user tokens as a type of their own beside service account tokens: rejected, two concepts for the same task.
- Rails' `has_secure_token`: not as is, it stores the token in plain text; Trivista uses its generator and stores the digest. `generates_token_for`: rejected, its tokens are signed with `secret_key_base`, so rotating the key would end every token in CI.
- Revoking the tokens of a user who left by deactivating the user (ADR 0005): gone with deactivation (ADR 0017).

## Consequences

- Supersedes ADR 0005.
- A token does not end with its creator's access: whoever leaves still knows the plain text of the tokens they created, also in a group's service accounts, until the tokens expire or a manager revokes them. The token list shows the creator for that.
- A revoked token leaves no trace in Trivista. Every upload and environment report keeps the name of the service account it came with as text, so that the pages still say who sent it once the service account is gone.
