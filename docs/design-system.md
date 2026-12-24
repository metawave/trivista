# Design System

Ledger: dense, read-only developer UI, table-first; severity owns the warm colours, structure comes from borders; light and dark mode under the same rules. Chosen from four directions in the UX round (Design canvas with Ledger's pages in both modes at desktop width and 375 px: https://claude.ai/artifact/TVbtqAAEuZGRaGqpWcNvdo). Three places hold it:

- `app/assets/stylesheets/application.css` is the source of truth in code. Values (colours, sizes, radii) live only there as `:root` tokens, each colour as `light-dark(<light>, <dark>)`; reference tokens and existing classes, add a token before adding a raw value.
- `/design` (development and test only, no sign-in) renders every token, class and markup helper live with sample data, the patterns of later slices too; check new UI against it.
- `test/integration/design_test.rb` checks every colour pair that carries text against WCAG AA (4.5:1; the CRITICAL and HIGH marks against the panel 3:1) in both modes, and that the severity marks keep their order.

## Principles

- **Answer first, then the evidence.** A page whose question has a one-sentence answer opens with it (see Verdict); the tables below are the evidence.
- **Counts, not scores.** Risk shows as Findings per Severity, plus known exploited (KEV) and fixable. No weighted score, no grade.
- **Appeared and disappeared stay apart.** `+1 M −1 C −3 H`, never a net `−3`.
- **Never a zero that isn't one.** Where an SBOM or a Scan is missing, the place shows a gap and every count that includes it is a lower bound, `C 1+?` ("1 or more CRITICAL"); an unknown count is `?`. An SBOM that is not evaluated makes counts a lower bound too, fixable and ignored included. A Findings Diff over only one source shows it and marks the other ("Scan not compared"), with "No change known" instead of "No change".
- **Glossary words in the UI**, capitalised as in `CONTEXT.md`: Product, Repo, Branch, Default Branch, Commit, Image, Image Version, Third-party Image, System, Environment, Environment Report, Reporter, Running State, Next State, Findings Diff, Inventory Diff, Ignore Rule, Service Account, Upload Token, Owner.
- **Owner beside every name** (ADR 0019): two Owners can have a Product of the same name.
- **Links are filters.** Filters, sorting and views of one record are links with one query param each, preserving the others, the current one `aria-current="page"`; no `<select>` with an Apply button.

## Colour and appearance

- The page follows the system's `prefers-color-scheme`. The header's toggle offers the other mode and stores `light` or `dark` in the `theme` cookie (`ThemesController`); the layout renders it as `<html data-theme>`, so there is no flash and no script. The toggle submits with a full reload (`data-turbo="false"`), because Turbo keeps `<html>`; without JavaScript it works the same. Which of the two toggle buttons shows is CSS: the stored theme, else the media query. "Follow the system's appearance" in the account menu deletes the cookie.
- `light-dark()` needs Chrome 123, Safari 17.5 or Firefox 120; older browsers get uncoloured tokens, and every mark still carries its letter.
- Severity: `--sev-<c|h|m|l|u>` with `--sev-<level>-on` for its letter. The heavier, the more a mark stands out from the panel: dark CRITICAL to light LOW on the light page, light CRITICAL to dark LOW on the dark one, UNKNOWN least, so the order survives greyscale in both modes. Every mark carries its letter or word, a zero too where no column header names it (`C 0`, outlined).
- One accent (`--accent`, text on it `--accent-on`) for links, primary actions, focus, the current filter's underline and what appeared.
- What disappeared or does not count (an ignored Finding) is neutral grey with its severity outlined; never a severity fill, never a success green, because gone is not safe.
- Gaps are amber (`--warn-*`), dashed, with the warning icon, and say what is missing. "Not evaluated" (an evaluation that has not run yet, or failed in fewer than two nightly runs in a row) is neutral, dashed, with a clock, and no gap: it resolves itself. One that failed in the last nightly run and the one before is the gap "Evaluation failing".
- Destructive actions are buttons with text in `--danger-text`; red fills stay with severity.
- The logo's square is `--logo-bg`; in dark mode it drops out and the three bars are the mark. The favicon (`public/icon.svg`, and `public/icon.png` rendered from it at 512 px with `rsvg-convert -w 512 -h 512 -b "#15181d"`) is the same logo with the light-mode square fixed, so it reads on light and dark tabs; a change to `logo` changes it too.

## Type and layout

- IBM Plex Sans for UI, IBM Plex Mono for anything a developer copies: SHAs, IDs, versions, paths, image refs, names of repos, branches, groups and service accounts. Self-hosted in `app/assets/fonts` (OFL). Body 14 px, `h1` 24, a verdict 22, panel headings 15.
- Controls are 36 px (`--control-height`), small ones and filter links 32 px.
- Pages use `.page` (1360 px): lists and overviews full width, settings, detail and admin pages `.page--narrow`, single forms `.page--form`.
- The header (`.top`) holds the brand, the places (Overview, Systems; an Environment page counts as Systems), the freshness, the appearance toggle and the account menu: Service Accounts and Upload Tokens, Users (Admins), follow the system, Sign out. The menu is a `<details class="menu">`; the `menu` Stimulus controller closes it on Escape (focus back on it) and on a click outside. A skip link leads to `<main id="main">`, which every page has.
- A page starts with `.crumbs` when it sits below another page, then an `.eyebrow` (what the page is about) or the `h1`, a `.sub` line (Owner, Visibility), and `.actions` or view links (`.filters`) beside it in a `.head`.

## Verdict

A verdict is one sentence in `h1.verdict` (or `.verdict__sub` under a name), then `.verdict__sub` with the context. Each is a helper that is a small decision table with its own tests, the tricky case first:

- Commit page (`findings_diff_verdict`, `findings_diff_context`): what the Commit removes and brings per Severity, "Removes 1 HIGH and 2 MEDIUM, brings 1 new MEDIUM.", "Changes no Findings.", or why there is nothing to compare (no Predecessor, or what each side is missing or has not evaluated: "this Commit has no Scan; its Predecessor has no SBOM."); then what was not compared, the one direct Package update ("rails 8.0.2 → 8.1.1 and 13 other Packages", else the counts of the Inventory Diff, "3 Packages changed, 1 added"), the Predecessor and why it is that one, and whether the Commit is in the Next State, only on its Branch or no longer a tip.
- Image Version page (`findings_diff_verdict`, `image_version_context`): the answer of the commit page; the context names the base OS change before the Package change ("Base OS alpine 3.18.0 → 3.19.0, 14 Packages changed, compared with web@4f2a91c8e0b1, the previous Image Version of this Image."), then whether the Image Version is in the Next State, and why not, or that it is a Third-party Image. Whoever sees a Commit or Image Version only as it runs in an Environment they see reads where it runs instead ("Runs in Environment prod in k3s."), and a Commit never as "Tip of" its Branch.
- Overview (`overview_verdict`): the CRITICAL or known exploited Findings that entered the Risk of a Product or System the User sees since yesterday, per Severity and how many are known exploited ("3 Findings entered a Risk since yesterday: 2 CRITICAL and 1 HIGH, 2 of them known exploited."), else "No CRITICAL or known exploited Finding entered a Risk since yesterday."; the panel "New since yesterday" lists them with where they entered, only when there are any.
- Product, System and Environment page (`risk_verdict`): CRITICAL and HIGH of the Risk, where they are and how many are fixable ("4 CRITICAL and 8 HIGH in the Running State, 4 of them fixable."), else the lighter severities, else "No Findings"; "known" and a gap clause when part is unknown, and the Commits (in the Next State: Branch tips) and Image Versions not evaluated. The place is the Running State for a Product with Environments, else the Next State, "in the Environments without a Product" for a System and "in this Environment".
- Severity words take no plural; a Finding is counted once, so overlaps (a CRITICAL that is also KEV) are named as such ("2 CRITICAL, one of them known exploited").

## Tables

Lists are `stacked_table` (`TablesHelper`): a `.t.t--stack` in a `.scroll`, every part with its ARIA role, because some browsers drop table semantics once rows are flex boxes. `table_row`, `row_header` and `table_cell` build the rest; `table_cell(label:)` names a cell on phones.

- At 640 px and below the rows stack: the row header first (`.full`/`.wrap` cells take a line of their own, a `.lead` cell such as a sparkline shares the first line), then the counts with their letters, then labelled cells. Zero counts (`is-zero`), confirmations that nothing is wrong (`is-ok`, "Uploaded 5 minutes ago") and cells with nothing to say (`is-none`, "No change", "transitive") drop out; gaps, `?` and `+?` never do. Nothing scrolls sideways at 375 px.
- Severity columns carry the full word (`severity_columns`), CRITICAL to LOW; UNKNOWN only when a row of the table has one (`severities_shown`). Cells come from `severity_cells`: a grey `0` under the header, the lettered count otherwise, `+?` when the count is a lower bound (then a zero keeps its letter, as it stays on phones).
- Finding lists sort by severity, ignored rows last as `.is-ignored` with "Ignore Rule: <statement>". A diff marks rows `.is-new`, `.is-gone` (grey) and changed versions with `change_mark(:changed)`; `.is-group` rows head the groups of an Inventory Diff ("Changed · 14").
- An empty list is an `.empty` that says what is missing and how it arrives, never an empty table.

## Building blocks

Helpers render the recurring pieces; reach for them before writing markup: `icon`, `logo`, `nav_link`, `vh`, `group_chip`, `owner_label`, `severity_pill`, `severity_letter`, `severity_count`, `severity_counts`, `lower_bound`, `kev_mark`, `severities_shown`, `findings_delta`, `change_mark`, `gap`, `pending`, `freshness`, `error_messages`, `upload_gaps`, `image_version_label`, `base_os`, `report_age`, `product_link` (a name, linked only where the User sees the Product), `sparkline`, `trend_change`, `trend_chart`, and the table helpers above. Shared partials: `gaps`, `heavy_findings`, `visibility_form` and `delete_form` (Products and Systems). Inline SVG icons live in `ApplicationHelper::ICONS` (24 px stroke icons, `aria-hidden`); icon-only buttons get an `aria-label` that says what they do ("Switch to dark mode").

- `.panel` with `.panel__head` (`h2` and a `p` that says what the panel answers), `.panel__body`, `.panel__foot` (counting rules, links to more).
- `.facts` of `.fact`s (label, value) summarise a record under its head.
- `.note` explains a rule once, plainly (the Predecessor of a first upload, Risk without Environments).
- `.flash` (notice), `.flash--alert` (errors, also above form fields) and `.flash--warning`.
- `.gaplist` (partial `gaps`) lists what is missing, where, what it means for the numbers and who fixes it: an SBOM or Scan of a tip, a running Image Version or the Commit it was built from, a reported digest no upload has brought yet, the Commit of a Default Branch that has none while other Branches have one, an evaluation that keeps failing (Trivista's log names the cause), an Environment Report older than two days (`report_age`) and one naming a Product its Owner does not have. CI fixes what it uploads, the Reporter the Third-party Images it uploads without a Product.
- The freshness in the header (`freshness`) says how current the numbers are: when the latest nightly run finished evaluating and the dates of the vulnerability database and the KEV catalog then ("Evaluated 24 Dec 02:14 · vulnerability DB of 23 Dec · KEV of 24 Dec", the dates `.fresh__long` hidden on phones). Before the first nightly run, and once the latest finished more than a day ago (25 hours, for a run that takes longer than the one before), it is a gap ("No nightly run since 22 Dec 02:14"); so is a KEV catalog that neither that run nor the one before downloaded ("KEV of 20 Dec", "No KEV catalog"), shown on phones too.
- The age of an Environment Report (`report_age`) is a confirmation ("Reported 5 hours ago") or, after two days, a gap with its date; a Product with Environments shows "Next deploy changes" beside its Risk, a `findings_delta` of the Running State against the Next State, marked "Part unknown" while either state has a gap; its gap list, and the gap count of its Overview row, then hold the gaps of both states. The Overview's "Next deploy" column shows the same delta ("No change known" while part is unknown), and for a Product without Environments that its Risk is the Next State; its rows are cached until an upload, a report, an evaluation, a setting or a deletion changes what a Risk is computed from (`Risk.sources`).
- `.chip` for groups (`group_chip`), `.tag` for labels such as Default Branch, Admin and Third-party, `.kev` for KEV (`kev_mark`): beside the identifier of a Finding in the KEV catalog, and as "KEV 1" in the Overview's KEV column and the "Known exploited" fact of the Product, System and Environment page.
- An Image Version reads as the last part of its Image's name and the first 12 hex digits of its digest, `web@4f2a91c8e0b1` (`image_version_label`), with the full reference as its title; a Commit as the first 12 of its hash. The base OS (`base_os`) shows its change against the Predecessor like a version change, `~ alpine 3.18.0 → 3.19.0`.
- Forms that change data keep regular fields with a visible label: a `.form` of `.field`s (label, control, optional `.field__hint`) and a `.form-row` for fields beside their button. Deleting what has a name (a Product, a System) sits in its own `.panel--danger` with a `.title-danger` heading and asks to type the name; smaller deletions (revoking an Upload Token, deleting a Service Account) ask through `turbo_confirm`. A secret shown once sits in a `.token-secret` under a `.flash--warning`.

## Charts

Charts show the Trend from the Daily Counts (`TrendsHelper`); `/design` renders them with sample data. They are server-rendered inline SVG, with positions in SVG attributes, never in `style` attributes, so a strict Content Security Policy needs nothing extra: a sparkline (`sparkline`, `.spark`, C+H over 90 days, with its change as `trend_change`, ▲ +7, ▼ −4, ±0) in the Overview's rows and those of the Environments without a Product on the System page, and the trend (`trend_chart`, `.chart`: CRITICAL at the bottom, HIGH above at 80 %, on the Product page the Next State as a dashed line) on the Product and System page. Each day sits at its date, so a night without a run leaves the line straight over it; before the second Daily Count there is nothing to draw and the place says so. Axis labels are text, tooltips native `<title>`, and the numbers that matter also stand in a table (Daily Count, first day of the period against the latest, `+?` where part was unknown), so the chart is never the only carrier.

## Changing the system

Add a token (and its pair to the contrast test when it carries text), then a class in `application.css`, an example on `/design`, then use it in views, in one commit. A pattern of a later slice goes on `/design` with sample data first; its helper comes with the slice that first renders real data in it.
