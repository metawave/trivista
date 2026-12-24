# Sign-in only via OIDC, users from sign-in, groups by prefix

Trivista has no password login of its own and maintains no users or groups by hand. People sign in only via OIDC (`omniauth_openid_connect`, code flow), and the session part of `bin/rails generate authentication` keeps them signed in. The first sign-in creates the user; every sign-in takes name, groups and the admin role from the verified claims. A user is identified by issuer and subject (`iss`, `sub`), not by email address.

Groups come from the `groups` claim, which is not an OIDC standard claim and has to be set up in the identity provider. Only groups whose name starts with Trivista's group prefix (`OIDC_GROUP_PREFIX`) exist for Trivista: the others are dropped at sign-in and never stored, and only a group made for Trivista can own anything. Without the prefix every group of the identity provider would count, so Trivista does not boot without it. A group is identified by its claim value; the identity provider has to deliver stable values, names that are never reused, otherwise a new group inherits what an old one owned.

The login group (`OIDC_LOGIN_GROUP`) is required and carries the prefix. Whoever is not a member cannot sign in: no user is created, and a known user keeps the groups stored at the last sign-in. Without a login group every account of the identity provider could sign in. Members of the admin group (`OIDC_ADMIN_GROUP`, optional, also with the prefix) are admins. An admin sees every user with their groups and role and can end all sessions of a user. Who may sign in is decided in the identity provider alone: to take someone's access away, remove them from the login group there and end their sessions in Trivista.

## Considered Options

- All groups from the claim, as under ADR 0006: rejected. Trivista would store groups it has no use for, and any group of the identity provider could become an owner.
- A configurable name for the groups claim and a roles claim (ADR 0006): left out. The identity provider in use (Pocket ID) delivers `groups` and no roles.
- The rate limit that `bin/rails generate authentication` puts on the sign-in: removed with the password sign-in it was generated for. The hardening review kept it out (`docs/security.md`): nothing at Trivista's sign-in can be guessed, and OmniAuth redeems the code before any controller runs.
- Deactivating users in Trivista (ADR 0006): dropped. It duplicated the login group and served mainly to revoke the upload tokens of a user who left (ADR 0005).
- Break-glass admins set by environment variable that bypass the login group (ADR 0006), and the checks of ADR 0006 on the age of the sign-in and the callback: left out as special cases of the old login (ADR 0016). The hardening review kept them out (`docs/security.md`): sessions end 48 hours after the sign-in, the identity provider's own session decides how often a passkey is asked for, and without the identity provider nobody signs in, which is accepted.

## Consequences

- Supersedes ADR 0006.
- Groups and the admin role change at sign-in. A session ends at sign-out, at the next sign-in in the same browser, when an admin ends it, and 48 hours after the sign-in, as long as the identity provider's session lasts (`docs/security.md`); until then a user keeps the groups and role of their last sign-in, so whoever the identity provider takes out of the login group loses access within 48 hours. Sessions have no inactivity timeout. The nightly run deletes ended sessions.
- Renaming a group or the prefix in the identity provider drops the group from each user at their next sign-in.
- Without a correctly configured identity provider Trivista cannot be used. CI and reporters upload with upload tokens (ADR 0020).
