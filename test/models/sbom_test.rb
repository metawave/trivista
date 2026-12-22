require "test_helper"

class SbomTest < ActiveSupport::TestCase
  PARSED_SBOM = Data.define(:artifact_name, :document)

  test "deleting its branch, repo, project or artifact deletes the SBOM" do
    deletions = [ -> { Purge.new(branches(:shop_backend_main)).call }, -> { Purge.new(repos(:shop_backend)).call },
      -> { Purge.new(projects(:shop)).call }, -> { Sbom.sole.artifact.delete } ]

    deletions.each do |deletion|
      Upload.new(service_account: service_accounts(:shop_ci), project: "shop", repo: "backend", branch: "main", commit: "abc")
        .store_sbom(PARSED_SBOM.new(artifact_name: "app", document: { "bomFormat" => "CycloneDX" }))

      assert_difference -> { Sbom.count }, -1, &deletion
    end
  end
end
