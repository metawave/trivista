# Design System

Written for the removed app (history up to `ab41534`): slice 0 brings back the CSS, `/design` and fonts named here, and each slice rewrites the rules it touches in the new vocabulary.

Dense, read-only developer UI: severity first, structure through borders. Three places hold it:

- `app/assets/stylesheets/application.css` is the source of truth in code. Values (colors, sizes, radii) live only there as `:root` tokens; reference tokens and existing classes, add a token before adding a raw value.
- `/design` (development and test only, no login) renders every token, class and markup helper live; check new UI against it.
- `docs/design/` holds the sources of the Design canvas (https://claude.ai/artifact/MvLViJxrbTiST39eCe5vj9): `canvas.json` plus one `.dc.html` per artboard. They need the canvas runtime to render; republish them to a Design canvas to view or edit them.

## Color

- Severity owns the warm colors. Fills and on-colors come from `--sev-<level>` / `--sev-<level>-on`; the scale runs dark (CRITICAL) to light (UNKNOWN) so it reads in grayscale, and every severity mark carries its label or letter.
- One accent (`--accent`) for links, primary actions, focus, selection and "new".
- "No longer reported" stays neutral gray: it is not proof of a fix (CONTEXT.md: Diff), so it never borrows a success color.
- Ignored findings (ADR 0011) stay in the finding lists after the reported ones: a `tr.muted` row with an outlined `severity_badge` and, in place of the title, a dashed `chip--plain` "ignored" followed by the rule's statement. Like "no longer reported", they never take a severity fill, because they do not count.
- Destructive actions are text-colored buttons (`btn--danger`), keeping red fills for severity. Deleting a project, repo or branch also asks for the typed name (`confirmed?`, ADR 0007); a scan or an SBOM asks in a confirm dialog.

## Type and layout

- IBM Plex Sans for UI, IBM Plex Mono for anything a developer copies: SHAs, IDs, versions, paths, image refs, names of repos, branches and service accounts. Self-hosted in `app/assets/fonts` (OFL).
- Controls are 36 px (`--control-height`), small ones 32 px. Pages use `.page` (1360 px), `.page--narrow` for settings and lists, `.page--form` for single forms.
- Every page works at 375 px: wide tables sit in `.table-scroll`, toolbars wrap.

## Filtering

Filters are links, one query param each, preserving the other params; no `<select>` with an Apply button.

- Finding type: `.tabs` with `.tab[aria-current=page]` and a `.count`.
- Single choice (range, visibility): `.segmented` links with `aria-current="true"`.
- Branch of a repo: `.dropdown` (`<details>` with a `.dropdown__menu` of links) inside the `.header-card`; the default branch carries no `branch` param.
- Toggles (severity, only new): `.toggle` links with `aria-current="true"|"false"`; several severities travel as one comma list (`?severity=HIGH,LOW`).

Forms that change data (settings, tokens, service accounts) keep regular fields in `.field` with a visible label.

## Building blocks

Overviews (projects list, project) show `shared/count_tiles` and `shared/trend_panel`; the projects list puts the trend next to the top vulnerabilities in an `.overview-row` and sums only the projects its filters show. Detail pages of projects and repos open with a `.header-card`: `.header-card__field`s with an uppercase `.header-card__label` (name, branch, last scan), followed by page-level `.tabs.tabs--page`. Current findings come first; history and, on repos, the SBOMs sit in their own tabs.

Warnings about the page as a whole go between the header card and the tabs as `.flash--warning` (`warning`): on projects and repos with SBOMs an evaluation with a Trivy DB older than 48 hours and a KEV catalog downloaded more than 48 hours ago (`sbom_warnings`), on repos a Default Branch without SBOM (ADR 0011). In tables a missing value is a dashed chip (`unknown`, `not evaluated`, `no SBOM`), and an outdated one carries the `warning` icon and the word.

Helpers render the recurring pieces; reach for them before writing markup: `severity_counts`, `severity_badge`, `diff_chips`, `icon`, `logo`, `copy_button`, `nav_link`, `owner_label`, `visibility_label`, `warning`, `sbom_warnings`. Inline SVG icons live in `ApplicationHelper::ICONS` (24 px stroke icons, `aria-hidden`). Icon-only buttons get an `aria-label`.

## Changing the system

Change canvas, CSS and styleguide together: a new pattern gets drawn in the canvas's Components artboard (and its source copied to `docs/design/`), a class in `application.css`, an example on `/design`, then used in views.
