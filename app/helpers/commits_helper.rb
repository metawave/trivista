module CommitsHelper
  # The projection keeps only http(s) URLs (ADR 0021).
  def finding_identifier(finding)
    finding.url ? link_to(finding.identifier, finding.url, rel: "noopener noreferrer nofollow", target: "_blank") : finding.identifier
  end

  # A package for vulnerabilities and licenses, a path and line for misconfigurations and secrets (CONTEXT.md: Location).
  def finding_location(finding)
    if finding.package_name
      safe_join([ tag.span([ finding.package_name, finding.package_version ].compact.join(" "), class: "mono"), tag.span(finding.target, class: "muted") ], " ")
    else
      tag.span([ finding.target, finding.start_line ].compact.join(":"), class: "mono")
    end
  end

  # What a commit is missing: vulnerabilities and licenses need an evaluated inventory, misconfigurations and secrets
  # a scan (ADR 0013).
  def commit_gaps(commit)
    safe_join([
      (gap("no SBOM", title: "No vulnerabilities and licenses known") unless commit.evaluation),
      (gap("not evaluated", title: "The evaluation has not run yet") if commit.evaluation && !commit.evaluation.evaluated?),
      (gap("no scan", title: "No misconfigurations and secrets known") unless commit.scan_id)
    ].compact, " ")
  end

  def short_sha(commit)
    commit.sha.first(12)
  end
end
