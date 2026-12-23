# Feature branches expire, commits live as long as they are needed

Feature branches are short-lived. On them, what matters is the current state and the comparison with the predecessor; that a finding was fixed a month ago no longer matters. Without an integration with Git, Trivista cannot tell whether a branch was deleted. The nightly run therefore deletes inactive branches: branches other than the default branch with no upload for a set period. The period is set per product, 30 days by default; environments without a product use the period of their system.

Inventory, scan and findings belong to the commit or image version, not to the branch. A commit stays as long as something needs it: as the tip of a branch or its predecessor, or because a stored image version was built from it; then it stays even without its branch. The nightly run deletes older commits, including those of the default branch, and with them any inventory nothing uses anymore.

An image of a product with environments that has had no new image version and has run in none of them for one period is inactive, for example after a rename, and drops out of the next state. A product without environments keeps all its images there: a quiet library is not built again and still current. An image version stays as long as it is in the latest environment report of an environment or part of the next state, and for one more period after that; so does one built from a Git Tag. One built from a branch other than the default branch also stays while its branch stays, and goes with it unless it runs or is part of the next state. An environment that has sent no environment report for one period disappears; of each environment only the latest environment report is kept. Daily counts of products and systems are kept for good, those of an environment disappear with it. Products and systems are deleted only by people.

## Considered Options

- Keeping branches until someone deletes them (ADR 0008): rejected, feature branches stayed forever.
- Reporting branch deletion through a CI event: deferred, the period is enough. If 30 days get in the way, a CI `delete` event can remove the branch at once.
- A fixed retention by age as in ADR 0002: rejected. Whether something is needed depends on what refers to it, not on its age.

## Consequences

- A deleted branch whose commit still runs does no harm: the UI shows the commit with its repo.
- There is no commit history: inventory diff and findings diff exist only between the commits that stay.
- There is no quota: the amount of data follows from branches, image versions and shared inventories.
