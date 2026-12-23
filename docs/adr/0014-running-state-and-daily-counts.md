# Risk from the running state, trend from stored daily counts

Most products run within minutes of a merge: built from the default branch, tagged and rolled out by Flux. What is exposed is still what runs, not what is on `main`. The risk of a product therefore comes from its running state, with the next state shown alongside.

## Running state

A reporter sends a runtime report for every environment at least daily, listing the digests of the running image versions, even when nothing changed. CI uploads the SBOM of each image version it builds together with digest and commit. Through the digest, Trivista finds the commit of a reported own image version, and with it the commit's inventory and scan; the OCI label `org.opencontainers.image.revision` is only a fallback when CI sends no commit. A third-party image version has only its own inventory and scan.

The answer to a runtime report lists, per digest, whether the SBOM or the scan is missing. The reporter generates and uploads those, mostly for third-party images; they belong to the owner of its service account. A missing commit of an own image version is something the reporter cannot fix. Missing parts, an environment without a runtime report and a runtime report older than two days show up in the UI as gaps instead of silently falling back to the default branch.

A runtime report can assign its environment to a product, but only to a product of the same owner as its service account. An assignment made in Trivista overrides the runtime report, including all later ones. An environment without an assignment belongs only to the system. Third-party images in a product's environment count towards that product's risk, those in shared environments towards the system's.

## Risk

The risk of a product is the findings, not ignored, of all image versions in its environments, for own images including the inventory and scan of their commits. It is counted per location: the same CVE in two images counts twice, because it has to be fixed in two places. Only when the source and image inventory of the same commit contain the same package does it count once. The UI also shows the risk per environment.

The next state is the tips of the default branches and the image versions most recently built from them. A product without an environment, such as a library, has it as its risk. A product with environments shows it alongside, with the difference to the running state: what the next deploy fixes or introduces.

## Daily counts and trend

Every night after the evaluation, Trivista stores the daily count of every product and every system: the number of findings per type and severity, and whether it comes from the running or the next state. The trend reads only these rows; daily counts are kept for good. A quarter costs 90 small rows per product.

## Alarm

After every evaluation, a mail goes to the alarm address when the risk of a product or system gains a finding that is `CRITICAL` and not ignored, or listed in the KEV catalog, and has not been alarmed yet.

## Considered Options

- Computing the trend from scans (ADR 0008): rejected. It needed an activity window that dropped quiet artifacts from the trend after 30 days, and a retention that spared the counters of old scans.
- Risk from the default branch: rejected, it shows a state that does not run yet or no longer runs.
- Counting only one production environment: rejected. A test environment in the same system can be attacked as well.
- Reading the commit only from the OCI label: rejected. Not every build sets it, and third-party images have none.
- Assigning environments only in Trivista: rejected. Whoever already declares their namespaces with a label would have to assign each one by hand as well.

## Consequences

- Supersedes the trend and counters of ADR 0008.
- A reporter that stops freezes the running state; the UI shows the age of the latest runtime report.
- A daily count does not change when an ignore rule is added later.
