# The packages and dependencies of a commit, projected from its SBOM (ADR 0013, ADR 0021). Commits with the same
# contents share one inventory of their owner, found by the digest of the projection.
class Inventory < ApplicationRecord
  Package = Data.define(:ecosystem, :name, :version, :licenses, :purl, :direct)
  # An entry of the inventory diff: no versions before means added, none after removed (CONTEXT.md: Inventory Diff).
  # Direct when the root needs it, after the change or, if removed, before.
  Change = Data.define(:ecosystem, :name, :before, :after, :direct)

  belongs_to :owner
  has_many :evaluations

  def self.store!(owner, sbom)
    owner.inventories.find_by(digest: sbom.digest) || owner.inventories.create_or_find_by!(digest: sbom.digest) { it.sbom = sbom.projection }
  end

  # The components with a PURL; the root, lock files and the operating system are not packages. A package is direct
  # when the root or one of those needs it.
  def packages
    @packages ||= begin
      components = sbom["components"]
      roots = [ sbom.dig("metadata", "component", "bom-ref"), *components.reject { it["purl"] }.pluck("bom-ref") ]
      direct = sbom["dependencies"].select { roots.include?(it["ref"]) }.flat_map { it["dependsOn"] }.to_set

      components.select { it["purl"] }.map do |component|
        ecosystem = component["purl"][%r{\Apkg:([^/]+)/}, 1]
        # As Trivy names packages in findings: group:artifact for Maven, @scope/name for npm.
        name = component.values_at("group", "name").compact.join(ecosystem == "maven" ? ":" : "/")
        Package.new(ecosystem:, name:,
          version: component["version"], purl: component["purl"], direct: direct.include?(component["bom-ref"]),
          licenses: component["licenses"].to_a.map { it.dig("license", "id") || it.dig("license", "name") || it["expression"] })
      end.sort_by { [ it.ecosystem.to_s, it.name, it.version.to_s ] }
    end
  end

  # Packages are compared by ecosystem and name, so that a version update shows as a change.
  def changes_since(other)
    before, after = [ other, self ].map { |inventory| inventory.packages.group_by { [ it.ecosystem.to_s, it.name ] } }
    (before.keys | after.keys).sort.filter_map do |key|
      versions = [ before, after ].map { it.fetch(key, []).map { it.version.to_s }.sort }
      Change.new(*key, *versions, (after[key] || before[key]).any?(&:direct)) unless versions.first == versions.last
    end
  end
end
