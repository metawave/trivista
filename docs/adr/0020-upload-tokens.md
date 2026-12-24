# Uploads only with upload tokens of owners

Uploads authenticate only with upload tokens, and every upload token belongs to an owner, a user or a group (ADR 0019). Tokens exist only in Trivista, not in the identity provider, because uploaders can be external: pipelines, reporters, other organizations' CI. Personal uploads use a token owned by the user; there is one kind of token. A token has a description that names who uploads with it, such as a pipeline or a reporter; it is required, at most 80 characters long, but need not be unique, so that a new token can take the description of the one it replaces.

An upload token only allows uploads of SBOMs, scans and environment reports. Reading needs a signed-in user, so a token leaked from CI makes no data readable. The token is shown once in plain text when it is created and stored only as a SHA-256 digest. It has a mandatory expiry date at most `UPLOAD_TOKEN_MAX_LIFETIME_DAYS` (default 365) days after its creation, works through that date, and can be revoked at any time; revoking deletes it. A token is rotated with two: create the new one, swap it in CI, revoke the old one. The token list shows each token's description, owner, who created it, when it expires and when it was last used, so that orphaned tokens can be found.

The managers of an owner (ADR 0019) create and revoke its tokens. A user creates a token for themselves or for one of their groups, never for another group.

CI names the product (and the repo) with every upload. The name is looked up in the namespace of the token's owner, and a name not known there creates the product at that owner (ADR 0012). A token therefore never writes into a product of another owner. Parallel first uploads of a product race for its name; the unique index on owner and name lets one of them create it and the others find it.

Every upload and environment report keeps the description of its token as text, not a reference to the token, and its page names it as who uploaded or reported it. Revoking a token leaves those pages as they are.

## Considered Options

- Service accounts, an identity of an owner that cannot sign in and holds its tokens: dropped. It was a named folder for tokens; its one visible use, naming who uploaded, works as well with the token's description kept as text, and rotation works with two tokens.
- Service users in the identity provider: rejected, external uploaders cannot be represented there.
- Personal user tokens as a type of their own beside the tokens of groups: rejected, two concepts for the same task.
- Rails' `has_secure_token`: not as is, it stores the token in plain text; Trivista uses its generator and stores the digest. `generates_token_for`: rejected, its tokens are signed with `secret_key_base`, so rotating the key would end every token in CI.
- Revoking the tokens of a user who left by deactivating the user (ADR 0005): gone with deactivation (ADR 0017).

## Consequences

- Supersedes ADR 0005.
- A token does not end with its creator's access: whoever leaves still knows the plain text of the tokens they created, also those of a group, until the tokens expire or a manager revokes them. The token list shows the creator for that.
- A revoked token leaves no trace in Trivista but its description on what it uploaded.
- The description shows to whoever sees what the token uploaded, not only to the owner's managers.
