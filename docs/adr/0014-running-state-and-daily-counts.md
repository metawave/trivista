# Risk from the running state, trend from stored daily counts

Most products run within minutes of a merge: built from the default branch, tagged and rolled out by Flux. What is exposed is still what runs, not what is on `main`. The risk of a product therefore comes from its running state, with the next state shown alongside.

## Running state

A reporter sends an environment report for every environment at least daily, listing the digests of the running image versions, even when nothing changed. CI uploads the SBOM of each image version it builds together with digest, commit and the branch or Git Tag it built from; the commit cannot tell, since CI may upload the image before the commit. Through the digest, Trivista finds the commit of a reported image version built by CI, and with it the commit's inventory and scan. The digest is the one buildx pushes, for a multi-platform image the digest of its index, which Kubernetes also reports as the `imageID` of a container. A third-party image version has only its own inventory and scan.

A reported digest finds its image version among the images of the environment's product first, then among the third-party images that the owner of the system uploaded without a product, never among those of another owner; within each of these, a digest is one image version, also under two image names. The environment report keeps the digests it lists, not the image versions found, so that a digest uploaded after the report and an assignment made later count at once.

The answer to an environment report lists, per digest, whether the SBOM or the scan is missing. The reporter generates and uploads those, mostly for third-party images, without a product; they belong to the owner of its token. The answer asks only for what such an upload completes: both for a digest no upload has brought yet, and what a third-party image version without a product lacks. An image version of the product is CI's: the reporter cannot fix a missing commit of an image version built by CI, and an upload without a product would not reach it. Missing parts, an environment without an environment report, an environment report older than two days and a report naming a product its owner does not have show up in the UI as gaps instead of silently falling back to the default branch.

An environment report can assign its environment to a product, but only to an existing product of the owner of its token (ADR 0012); naming one that does not exist leaves the environment with the system until a later report finds it. An assignment made in Trivista by the managers of the system, to a product of the system's owner or to the system alone, overrides the environment report, including all later ones; once removed, the latest report decides again. The assignment to the system alone keeps a shared service with the system even when its report names a product. An environment without a product belongs only to the system. Third-party images in a product's environment count towards that product's risk, those in environments without a product towards the system's; an image version running in both counts for both.

## Risk

The risk of a product is the findings, not ignored, of all image versions in its environments, for images built from its repos including the inventory and scan of their commits. It is counted per location: the same CVE in two images counts twice, because it has to be fixed in two places. An image version running in several environments, such as test and production, has the same locations and counts once; and when the source and image inventory of the same commit contain the same package, it counts once: a vulnerability or license of the image version that the commit has for the same package, by name and version, is left to the commit. Ignored findings drop out first: one that only the commit ignores counts with the image version. The UI also shows the risk per environment, so these do not add up to the risk of the product.

The next state is the tips of the default branches and, of each image, the image version uploaded last of those built from a default branch or a Git Tag, whether it runs yet or not, except those of inactive images (ADR 0015), and the third-party image versions of the product's environments as they run, since nothing tells Trivista what will replace those. The difference to the running state thus shows what the next deploy of the product's own images fixes or introduces; in it a finding stays the same where it has the same identifier, package and severity in the same repo or image, so that a new tip or a new image version shows only what it changes. Products released by tag roll out the tag's build, others the build of the default branch; the newer of the two wins, without a setting per product. An image version of a feature branch shows on its commit's page but not in the next state, and a default branch tip without an image build keeps the image version built before. A product without an environment, such as a library, has its next state as its risk.

## Daily counts and trend

Every night once the evaluations are through, Trivista stores the daily count of every product, every system and every environment without a product: the number of findings per type and severity, and whether part of the risk was unknown, so that a count from a day with a gap stays a lower bound. Of a product it stores both states: the next state, and with environments also the running state, which is then its risk; so its trend shows the risk and, dashed, what the next deploy would make of it. A second run on the same day replaces the day's counts. The trend reads only these rows; daily counts of products and systems are kept for good (ADR 0015). A quarter costs 90 small rows per product, 180 with environments. The system page shows the trend of each environment without a product, so the lifecycle of a shared service such as PocketID or Postgres stays visible without making it a product.

## Alarm

After every evaluation, a mail goes to the alarm address when the risk of a product or system gains a finding that is `CRITICAL` and not ignored, or listed in the KEV catalog, ignored or not, and for which no alarm has been raised yet. Environments without a product alarm through their system; they have no alarm address of their own. After the evaluation of an upload the products and systems of the inventory's owner check their risk, the only ones its findings reach; the nightly run lets every product and system check once its evaluations are through, instead of after each of them. The run and its daily counts commit first; then each product and system checks on its own, so one that fails is logged, the others still alarm, and the nightly job fails afterwards, for Solid Queue to keep as failed.

A finding alarms once per location, the repo of its commit or the image of its image version, and per reason: a `CRITICAL` finding that later enters the KEV catalog alarms again. Trivista records each such finding with the day it entered the risk also where there is no alarm address, so the Overview shows what is new since yesterday, and an address set later alarms only for what enters after it. The record goes with its product or system; a finding that leaves the risk and returns does not alarm again. The mail names only identifiers, severities, packages and the repo or image, and links to the product or system page: mail leaves Trivista's sign-in, the details stay behind it. Its delivery is enqueued in the transaction that records the findings and retries for about four hours, then Solid Queue keeps it as failed.

## Considered Options

- Computing the trend from scans (ADR 0008): rejected. It needed an activity window that dropped quiet artifacts from the trend after 30 days, and a retention that spared the counters of old scans.
- Risk from the default branch: rejected, it shows a state that does not run yet or no longer runs.
- Counting only one production environment: rejected. A test environment in the same system can be attacked as well.
- Reading the commit from the OCI label, also as a fallback: rejected. Not every build sets it, third-party images have none, and CI sends the commit with the upload.
- Only image versions built from the tip of a default branch in the next state: rejected. A tip without an image build, such as a change to the docs, would drop the image, and products released by tag would never have one.
- A setting per product whether its tags or its default branch make the next state: rejected. The newest build of either is what rolls out next.
- Assigning environments only in Trivista: rejected. Whoever already declares their namespaces with a label would have to assign each one by hand as well.

## Consequences

- Supersedes the trend and counters of ADR 0008.
- A reporter that stops freezes the running state; the UI shows the age of the latest environment report.
- Environments come into being only with an environment report, so an environment without one does not arise; a system or product whose reporter never reported an environment simply has none.
- A daily count does not change when an ignore rule is added later.
