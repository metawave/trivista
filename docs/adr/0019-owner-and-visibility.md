# Owner and visibility of products

A product belongs to one owner: a user or a group, and only a group made for Trivista (ADR 0017). Its name is unique per owner, so two owners can each have a product of the same name; the UI therefore always shows the owner beside the name. Systems have owner and visibility under the same rules, and are managed and deleted the same way; an environment report creates a system as a CI upload creates a product (ADR 0012).

An environment is visible to whoever sees its system, and an environment of a product also to whoever sees the product, since it is part of both. What runs in a visible environment is visible with it: its image versions, third-party ones without a product included, and the commits CI built them from, so that a system's viewers see what runs there and a product's viewers its third-party images. Only what runs, not its history: the predecessor of such an image version or commit, and the other image versions built from such a commit, show only to whoever sees them too; for anyone else the page compares with nothing, as without a predecessor, and says in which of the environments they see it runs instead of whether a later tip or image version replaced it. A third-party image version without a product is also visible to the managers of its owner, before any environment runs it.

The visibility of a product is `user` (only the owner user), `group` (the members of a group) or `public` (every signed-in user, never anyone anonymous). A user's product starts with `user`, a group's product with `group`. For a group's product `group` always means its own group, and `user` does not exist. A user's product can be made visible to one of the owner's groups; if the owner later loses that group, the product stays visible to it, and a change of the group can only pick one of the owner's current groups.

The owner user, the members of the owner group and admins manage a product: they set its visibility and delete it, confirmed by typing its name, and they create and revoke the owner's upload tokens (ADR 0020). They also set the alarm address of a product or system (ADR 0014). Deleting is needed because products come into being with CI uploads (ADR 0012): a typo in a pipeline would otherwise stay for good. Who manages a product always sees it; admins see every product.

A product outside a user's visibility answers `404`, not `403`, so its existence stays hidden; so do systems and environments outside it, the settings of a product or system the user does not manage, the assignment of an environment of a system the user does not manage, and upload tokens of owners the user does not manage.

## Considered Options

- An environment of a product visible only with the product: rejected, a system's viewers, such as whoever runs the cluster, need to see everything that runs in it.

- `403` for a product the user sees but does not manage: rejected, `404` throughout keeps one rule.

## Consequences

- Supersedes ADR 0007.
- Owners are records of their own, a user or a group name, created with the first thing they own; products, systems and upload tokens point to their owner.
- Group membership counts as of the last sign-in (ADR 0017): whoever leaves a group keeps seeing and managing its products until their next sign-in, which the end of a session forces within twelve hours, or until an admin ends their sessions.
- A group that disappears from the identity provider keeps its products, systems and upload tokens; only admins manage them then.
