module ImageVersionsHelper
  # The last part of the image name and the start of the digest, as in "web@4f2a91c8e0b1"; the full name and digest
  # in the title. A reported image version without an upload has only the name its report gives.
  def image_version_label(version, name: version.image.name)
    tag.span("#{name.split("/").last}@#{short_digest(version)}", class: "mono", title: "#{name}@#{version.digest}")
  end

  def short_digest(version)
    version.digest.delete_prefix("sha256:").first(12)
  end

  # Where an image version built from a commit comes from: "on main" or "at Git Tag v1.0".
  def built_on(version)
    version.git_tag ? safe_join([ "at Git Tag ", tag.span(version.git_tag, class: "mono") ]) : safe_join([ "on ", tag.span(version.branch_name, class: "mono") ])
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
  # Without its history, only where it runs (ADR 0019).
  def image_version_context(version, history: true)
    os = version.operating_system_change&.then { "Base OS #{base_os_change(*it)}" }
    place = history ? image_version_place(version) : "Runs in #{running_place([ version ])}."
    safe_join([ *comparison(version, "the previous Image Version of this Image", lead: os), place ], " ")
  end

  def image_version_place(version)
    if version.commit.nil? then "Third-party Image: it counts for the Product, or without one the System, of each Environment that runs it."
    elsif version.image.product.next_state.last.include?(version) then "In the Next State: the latest built from the Default Branch or a Git Tag."
    elsif version.releasable? && version.image.product.inactive_images.include?(version.image)
      "Not in the Next State: its Image is inactive, with no new Image Version and in no Environment for #{pluralize(version.image.product.inactive_after_days, "day")}."
    elsif version.releasable? then "Not in the Next State: a later Image Version of this Image was built from the Default Branch or a Git Tag."
    else "Not in the Next State: built from Branch #{version.branch_name}, not from the Default Branch or a Git Tag."
    end
  end
end
