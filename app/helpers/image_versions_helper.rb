module ImageVersionsHelper
  # The last part of the image name and the start of the digest, as in "web@4f2a91c8e0b1"; the full name and digest
  # in the title.
  def image_version_label(version)
    tag.span("#{version.image.name.split("/").last}@#{short_digest(version)}", class: "mono", title: "#{version.image.name}@#{version.digest}")
  end

  def short_digest(version)
    version.digest.delete_prefix("sha256:").first(12)
  end

  # "alpine 3.18.0 → 3.19.0", or with both names when the distribution changed.
  def base_os_change(before, after)
    "#{before} → #{before.name == after.name ? after.version : after}"
  end

  # The base OS from the inventory, with its change against the predecessor (rebuild plan, slice 3).
  def base_os(version)
    return gap("No SBOM") unless version.inventory
    return tag.span("none in the SBOM", class: "muted") unless (os = version.inventory.operating_system)

    change = version.operating_system_change
    tag.span(change ? safe_join([ change_mark(:changed), " ", base_os_change(*change) ]) : os.to_s, class: "mono")
  end

  # The Image Version page's context (docs/design-system.md, Verdict): what was not compared, the base OS and package
  # change, the predecessor and whether the image version is in the next state.
  def image_version_context(version)
    os = version.operating_system_change&.then { "Base OS #{base_os_change(*it)}" }
    safe_join([ *comparison(version, "the previous Image Version of this Image", lead: os), image_version_place(version) ], " ")
  end

  def image_version_place(version)
    commit = version.commit
    if commit.nil? then "Third-party Image: it counts in the Risk once an Environment runs it."
    elsif version.image.product.next_state.last.include?(version) then "In the Next State: built from the tip of the Default Branch."
    elsif commit.branch && commit.branch == commit.repo.default_branch && commit.branch.tip == commit
      "Not in the Next State: a later Image Version of this Image was built from the same tip."
    else "Not in the Next State: built from a Commit that is not the tip of a Default Branch."
    end
  end
end
