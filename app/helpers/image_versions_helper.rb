module ImageVersionsHelper
  # The last part of the image name and the start of the digest, as in "web@4f2a91c8e0b1"; the full name and digest
  # in the title.
  def image_version_label(version)
    tag.span("#{version.image.name.split("/").last}@#{short_digest(version)}", class: "mono", title: "#{version.image.name}@#{version.digest}")
  end

  def short_digest(version)
    version.digest.delete_prefix("sha256:").first(12)
  end
end
