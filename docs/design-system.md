# Design System

Dense, read-only developer UI: severity first, structure through borders. Three places hold it:

- `app/assets/stylesheets/application.css` is the source of truth in code. Values (colors, sizes, radii) live only there as `:root` tokens; reference tokens and existing classes, add a token before adding a raw value.
- `/design` (development and test only, no sign-in) renders every token, class and markup helper live; check new UI against it.
- `docs/design/` holds the sources of the Design canvas (https://claude.ai/artifact/MvLViJxrbTiST39eCe5vj9): `canvas.json` plus one `.dc.html` per artboard. They need the canvas runtime to render; republish them to a Design canvas to view or edit them. Its artboards still show the screens of the previous app.

The previous app (history up to `ab41534`) had more patterns for findings, filters and overviews: toggles, segmented controls, the branch dropdown, header card, tiles and the trend panel, in `application.css`, `/design`, `ApplicationHelper` and this file. The slice that first needs one brings it back in the new vocabulary, with its rule here.

## Color

- Severity owns the warm colors. Fills and on-colors come from `--sev-<level>` / `--sev-<level>-on`; the scale runs dark (CRITICAL) to light (UNKNOWN) so it reads in grayscale, and every severity mark carries its label or letter.
- One accent (`--accent`) for links, primary actions, focus, selection and "new".
- What only marks something as gone or not counted, such as a **Finding** that disappeared or an ignored one, stays neutral gray and never takes a severity fill or a success color.
- Destructive actions are buttons with text in `--danger-text`, keeping red fills for severity.

## Type and layout

- IBM Plex Sans for UI, IBM Plex Mono for anything a developer copies: SHAs, IDs, versions, paths, image refs, names of repos, branches and groups. Self-hosted in `app/assets/fonts` (OFL).
- Controls are 36 px (`--control-height`), small ones 32 px. Pages use `.page` (1360 px).
- Every page works at 375 px: wide tables sit in `.table-scroll`, the header and button rows wrap.

## Building blocks

The layout holds the dark `.app-header` (brand, main nav with `nav_link`, the signed-in user and Sign out) and the `.flash-area`; the sign-in page is its own `.sign-in` card on the chrome color. Lists are a `.table` in a `.panel.table-scroll`. Groups show as `.chip.chip--fill`, the admin role as `.badge--admin`; an **Owner** shows as the user's name or its group chip (`owner_label`). An empty list is a `.panel.empty`.

A severity shows as `severity_badge`, outlined for a **Finding** that does not count (ignored or gone); counts per severity as `severity_counts`, one segment with letter and number per severity that occurs and a dash for none. Finding tables sort by severity with ignored rows last; such a row is `.muted` and shows a dashed `ignored` chip with the rule's statement. What is missing, such as an SBOM, a scan or an evaluation that has not run, is a dashed chip (`gap`), never an empty cell or a zero. A diff marks rows `.diff__new` (accent), `.diff__gone` and `.diff__changed` (neutral). Views of one record switch with `.tabs`: links with one query param, the current one `aria-current="page"`, an optional `.count`. A `.panel__head` titles a part of a panel; `--stack` puts a `.note` under the title.

A page starts with its `h1`, under a `.breadcrumb` when it sits below another page, and with a `.page-head` when it has an action beside the title; the subline is `.page-head__sub`. Lists and overviews take the full `.page`, settings and detail pages `.page--narrow`, single forms `.page--form`.

Filters are links, one query param each, preserving the other params; no `<select>` with an Apply button. Forms that change data keep regular fields with a visible label: a `.form` of `.field`s (label, control, optional `.field__hint`) and a `.form-row` for fields beside their button; errors show as `.flash--alert` above the fields (`error_messages`). Destructive actions are `.btn--danger`; deleting what has a name (a **Product**) sits in its own `.panel--danger` section with a `.title-danger` heading and asks to type the name, smaller ones (revoking a token, deleting a service account) ask through `turbo_confirm`. A secret shown once sits in a `.token-secret` under a `.flash--warning`.

Helpers render the recurring pieces; reach for them before writing markup: `icon`, `logo`, `nav_link`, `group_chip`, `owner_label`, `error_messages`, `severity_badge`, `severity_counts`, `gap`. Inline SVG icons live in `ApplicationHelper::ICONS` (24 px stroke icons, `aria-hidden`). Icon-only buttons get an `aria-label`.

## Changing the system

Change canvas, CSS and styleguide together: a new pattern gets drawn in the canvas's Components artboard (and its source copied to `docs/design/`), a class in `application.css`, an example on `/design`, then used in views.
