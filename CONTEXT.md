# Trivista

Shows for each product which risks sit in its source, its images and the environments it runs in, and whether these risks rise or fall over time.

## Language

### Product and source

**Product**:
An app, service or library built from its own **Repos**, with its own lifecycle, whose risk Trivista shows: its **Repos**, the **Images** built from them and the **Environments** it runs in. Belongs to an **Owner**.
_Avoid_: Project, Software, Application, App

**Repo**:
A Git repository of a **Product**.
_Avoid_: Repository, Codebase

**Branch**:
A branch of a **Repo**. An **Inactive Branch** disappears from Trivista.
_Avoid_: Ref

**Default Branch**:
The **Branch** of a **Repo** that the **Next State** comes from; never disappears.
_Avoid_: Main branch

**Inactive Branch**:
A **Branch** other than the **Default Branch** that has had no **Commit** upload for a number of days set per **Product**.
_Avoid_: Stale branch, Dead branch

**Commit**:
A Git commit of a **Repo**, uploaded on a **Branch**; can have an **Inventory** and a **Scan**. While an **Image Version** holds it, it stays even without its **Branch**, and so does its **Predecessor**; one that an **Image Version** names before CI uploads it has no **Branch** yet.
_Avoid_: Revision, SHA

**Git Tag**:
A Git tag of a **Repo**, such as `v1.4.0`, that CI builds an **Image Version** from. Like one built from the **Default Branch**, such an **Image Version** can be the one of its **Image** in the **Next State**.
_Avoid_: Tag, Release

### Images and runtime

**Image**:
A container image, identified by its name including the registry, without tag and digest, or by its local name if it was built on a Docker host and never pushed; either built from a **Repo** of the **Product** or a **Third-party Image**.
_Avoid_: Container, Artifact

**Inactive Image**:
An **Image** of a **Product** with **Environments** that has had no new **Image Version** and has run in none of them for the number of days set per **Product**; drops out of the **Next State**. The **Images** of a **Product** without **Environments** never become inactive.
_Avoid_: Stale image, Orphaned image

**Image Version**:
An **Image** at one digest; can have an **Inventory** and a **Scan**. If built from a **Repo**, it knows the **Commit** it was built from and the **Branch** or **Git Tag** CI built it on. "Tag" alone means a container tag, which Trivista drops.
_Avoid_: Tag, Build, Release

**Third-party Image**:
An **Image** that is not built from a **Repo** of the **Product**, such as Postgres or Redis. One that a **Reporter** uploads without a **Product** belongs to the **Owner** of its **Upload Token**, and counts for every **Environment** of that **Owner** that runs it.
_Avoid_: Foreign image, External image

**System**:
A runtime platform with **Environments**, such as a Kubernetes cluster or a Docker host. Belongs to an **Owner**.
_Avoid_: Cluster, Platform, Infrastructure

**Environment**:
A named part of a **System** in which **Image Versions** run, such as a namespace or a Compose project. Not a stage: test and production of a **Product** are two Environments. Belongs to a **Product**, or without one only to the **System**, such as a shared service like PocketID or Postgres, or a third-party app run as is.
_Avoid_: Namespace, Stage, Deployment

**Environment Report**:
The list of **Image Versions** running in an **Environment** at one point in time, pushed by a **Reporter**.
_Avoid_: Runtime report, Snapshot, Deployment report, Inventory

**Reporter**:
Whatever sends **Environment Reports** with an **Upload Token**: a job in the **System**, a script on the host or a deploy step in CI; Trivista ships one for Kubernetes clusters and Docker hosts. The **Systems** it reports belong to the **Owner** of the token.
_Avoid_: Agent, Collector

**Running State**:
The **Image Versions** in the latest **Environment Reports** of all **Environments** of a **Product** with their **Inventories** and **Scans**, and for **Images** built from its **Repos** also the **Inventory** and **Scan** of the **Commit** they were built from. Determines the **Risk** of the **Product**.
_Avoid_: Production, Live

**Next State**:
What the next deployment brings: the tips of the **Default Branches** of a **Product**, of each **Image** the **Image Version** most recently uploaded of those built from a **Default Branch** or a **Git Tag**, whether it runs yet or not, except those of **Inactive Images**, and the **Third-party Images** of its **Environments** as they run.
_Avoid_: Staging, Main

### Inventory

**SBOM**:
The CycloneDX file that Trivy generates for a **Commit** or an **Image Version** and that CI or a **Reporter** uploads.
_Avoid_: BOM

**Package**:
A library or OS package with its ecosystem, name, version and license, such as a gem, a Maven artifact or a Debian package; identified by its PURL.
_Avoid_: Component, Library, Dependency

**Dependency**:
The relation that one **Package** needs another; direct or transitive.
_Avoid_: Edge, Requirement

**Inventory**:
The **Packages** and **Dependencies** of a **Commit** or an **Image Version**, taken from its **SBOM**. **Commits** and **Image Versions** with the same contents share one Inventory.
_Avoid_: SBOM, BOM, Bill of materials

**Predecessor**:
What a **Commit** or **Image Version** is compared with: the previous uploaded **Commit** of the same **Branch**, for the first upload of another **Branch** the tip of the **Default Branch**, if it has one; the previous **Image Version** of the same **Image**. The very first upload has none.
_Avoid_: Parent, Base

**Inventory Diff**:
The **Packages** that were added, removed or changed version between two **Inventories**.
_Avoid_: Dependency diff, Changeset

### Findings

**Finding**:
A risk of type vulnerability, misconfiguration, secret or license. A license is a **Finding** only for a language **Package**, such as a gem, an npm package or a Maven artifact, never for an OS **Package**.
_Avoid_: Issue, Alert, Vuln

**Location**:
Where a **Finding** occurs: a **Package** in the **Inventory** of a **Commit** or an **Image Version** for vulnerabilities and licenses, a path in a **Commit** or an **Image Version** for misconfigurations and secrets.
_Avoid_: Occurrence, Target

**Evaluation**:
Checking an **Inventory** against the current vulnerability database, the **KEV** catalog and Trivy's classification of the licenses of its language **Packages**; yields its vulnerability and license **Findings**.
_Avoid_: Rescan, Assessment, Scan

**Scan**:
The Trivy report of a **Commit** or an **Image Version** with its misconfigurations and secrets, uploaded by CI or a **Reporter**.
_Avoid_: Report, Run, Evaluation

**Findings Diff**:
The **Findings** that appeared or disappeared between a **Commit** or **Image Version** and its **Predecessor**.
_Avoid_: Delta, Changes

**Severity**:
The severity of a **Finding** as rated by Trivy (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`).
_Avoid_: Priority, Risk

**Ignore Rule**:
An entry with a justification in a `.trivyignore.yaml` that comes with an **SBOM** or a **Scan**, from the **Repo** for **Commits** and the **Images** built from it; deliberately excludes a **Finding**. An ignored **Finding** stays visible but does not count towards the **Risk**.
_Avoid_: Suppression, Exception, Allowlist

**Risk**:
The **Findings** that are not ignored, counted per **Location**: for a **Product** those in its **Running State**, without an **Environment** those in its **Next State**; for an **Environment** without a **Product** those of its **Image Versions**; for a **System** those of all its **Environments** without a **Product**. An **Image Version** running in several of the counted **Environments** counts once, and so does a **Package** in both the source and the image **Inventory** of the same **Commit**.
_Avoid_: Score, Exposure

**Daily Count**:
The **Risk** of a **Product**, a **System** or an **Environment** without a **Product** on one day, counted per type and **Severity**; of a **Product** with **Environments** also its **Next State**.
_Avoid_: Snapshot, History

**Trend**:
The course of the **Daily Counts** of a **Product**, a **System**, an **Environment** without a **Product**, or several of them together.
_Avoid_: Chart, History

### Alarm

**Alarm**:
A mail to the **Alarm Address** when the **Risk** of a **Product** or **System** gains a **Finding** that is `CRITICAL` and not ignored, or listed in the **KEV** catalog, ignored or not.
_Avoid_: Notification, Alert

**Alarm Address**:
The email address of a **Product** or **System** for **Alarms**; without one there is no **Alarm**.
_Avoid_: Notification email, Contact

**KEV**:
CISA's catalog of Known Exploited Vulnerabilities: CVEs that are known to be exploited.
_Avoid_: Exploit list

### Access

**User**:
A person signed in via OIDC.
_Avoid_: Account, Member

**Group**:
A group a **User** belongs to according to the identity provider, if its name carries Trivista's group prefix; the **User**'s other groups do not exist for Trivista.
_Avoid_: Team, Role

**Owner**:
The **User** or **Group** that a **Product**, **System** or **Upload Token** belongs to. Uploads with its **Upload Tokens** create **Products** and **Systems** at it, and the **Third-party Images** they upload without a **Product** belong to it.
_Avoid_: Creator, Maintainer

**Admin**:
A **User** who sees and manages every **Product**, **System**, **Upload Token** and **User**.
_Avoid_: Superuser, Root

**Visibility**:
Who may see a **Product** or **System**: the **Owner** **User**, a **Group** or all **Users**.
_Avoid_: Permission, Access level

**Upload Token**:
A secret of an **Owner** with which CI and **Reporters** upload **SBOMs**, **Scans** and **Environment Reports** into the **Owner**'s namespace, and nothing else. Its description names who uploads with it; every upload keeps it as text, also once the token is revoked.
_Avoid_: API key, PAT, Bot, Technical user
