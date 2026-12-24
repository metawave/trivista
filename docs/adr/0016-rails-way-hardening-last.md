# Rails way first, targeted hardening last

So far security was the base architecture: ASVS 5.0 Level 2 as the target from the first draft (ADR 0010), and security rules in almost every ADR. That distorted the design: custom upload limits, structure budgets, locks, quota and rate limit (ADR 0004), special cases in login and sessions (ADR 0006), and domain questions decided as security questions. Rails is secure by default. The rebuild therefore follows the Rails way: generators, defaults and built-ins as Rails ships them. Hardening is a separate, final step: a review, for example against ASVS, shows where Trivista needs something beyond Rails, and `docs/security.md` records it in one place.

What holds without a security target stays as a domain decision: sign-in only via OIDC with groups from the claims (ADR 0017), uploads only with upload tokens of owners (ADR 0020), owner and visibility (ADR 0019), now for products and systems, and no raw reports, SBOMs or ignore files in the database (ADR 0013, ADR 0021).

## Considered Options

- Security as the base architecture with ASVS Level 2 (ADR 0010): rejected, see above.

## Consequences

- Supersedes ADR 0004 and 0010. ADR 0005, 0006 and 0007 are cut down to their domain core in the rebuild (ADR 0020, 0017 and 0019).
- Hardening can bring back rules dropped now, such as a rate limit; then with the reason from the review. The review (`docs/security.md`) set the target to ASVS 5.0 Level 1 with the Level 2 requirements that protect the public upload API and the browser and that make sessions end. It brought back a rate limit on uploads per token, a request body limit in Puma and an absolute session lifetime, added a Content Security Policy and `Clear-Site-Data` at sign-out, and made sign-in end the session the browser had; it kept out the rate limit on sign-in and the special cases of ADR 0006 (ADR 0017).
