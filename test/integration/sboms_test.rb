require "test_helper"

# SBOM list of a repo, deleting SBOMs and the warnings about outdated vulnerability data (ADR 0011).
class SbomsTest < ActionDispatch::IntegrationTest
  setup do
    @project = projects(:alice_shared)
    @repo = @project.repos.create!(name: "shared-repo")
    @main = @repo.add_branch!("main")
    @feature = @repo.add_branch!("feature")
    @sbom = create_sbom(@main, "app", vulnerability_db_updated_at: 5.hours.ago)
    KevDownload.create!(created_at: 3.hours.ago)
  end

  test "viewers see the SBOMs of all branches with artifact, upload and Trivy DB, but no delete button" do
    feature_sbom = create_sbom(@feature, "lib")
    sign_in(sub: "dave-sub")

    get repo_path(@repo, view: "sboms")

    assert_response :success
    assert_select ".tab[aria-current=page]", text: /SBOMs\s*2/
    assert_select "tbody tr", 2
    assert_select "tbody tr:first-child#sbom_#{@sbom.id}", text: /main\s*Default\s*app.*#{@sbom.vulnerability_db_updated_at.to_fs(:db)}/m
    assert_select "tr#sbom_#{feature_sbom.id}", text: /feature\s*lib.*#{feature_sbom.uploaded_at.to_fs(:db)}\s*not evaluated/m
    assert_select "tbody button", 0
    assert_select ".flash--warning", 0
  end

  test "managers delete an SBOM and keep its scans" do
    scan = Scan.create!(branch: @main, artifact: @sbom.artifact, service_account: service_accounts(:alice_ci), commit_sha: "c0ffee",
      reported_artifact_type: "cyclonedx", reported_artifact_name: "app")
    sign_in

    get repo_path(@repo, view: "sboms")
    assert_select "tr#sbom_#{@sbom.id} form[action=?] button", sbom_path(@sbom), text: "Delete"

    assert_event_reported("trivista.deleted", payload: { record: "Sbom", id: @sbom.id, project_id: @project.id }) do
      delete sbom_path(@sbom)
    end
    assert_redirected_to repo_path(@repo, view: "sboms")
    assert_not Sbom.exists?(@sbom.id)
    assert Scan.exists?(scan.id)
  end

  test "SBOMs outside the managed projects answer not found" do
    sign_in(sub: "dave-sub")
    delete sbom_path(@sbom)
    assert_response :not_found

    sign_in(sub: "bob-sub", groups: [ "trivista-users" ])
    delete sbom_path(@sbom)
    assert_response :not_found

    assert Sbom.exists?(@sbom.id)
  end

  test "warns about SBOMs whose last evaluation used a Trivy DB older than 48 hours" do
    outdated = create_sbom(@feature, "lib", vulnerability_db_updated_at: 49.hours.ago)
    sign_in(sub: "dave-sub")

    get repo_path(@repo, view: "sboms")

    assert_select ".flash--warning", text: /Trivy DB from the last 48 hours for 1 SBOM:/
    assert_select "tr#sbom_#{outdated.id}", text: /outdated/
    assert_select "tr#sbom_#{@sbom.id}", text: /outdated/, count: 0
  end

  test "an SBOM never evaluated two days after its upload counts as outdated" do
    pending = create_sbom(@feature, "lib", uploaded_at: 47.hours.ago)
    sign_in(sub: "dave-sub")

    get repo_path(@repo)
    assert_select ".flash--warning", 0

    pending.update!(uploaded_at: 49.hours.ago)
    get repo_path(@repo)
    assert_select ".flash--warning", text: /for 1 SBOM:/
  end

  test "warns when the KEV catalog was not downloaded in the last 48 hours" do
    sign_in(sub: "dave-sub")

    KevDownload.delete_all
    get repo_path(@repo)
    assert_select ".flash--warning", text: /KEV catalog has not been downloaded yet/

    KevDownload.create!(created_at: 49.hours.ago)
    get repo_path(@repo)
    assert_select ".flash--warning", text: /KEV catalog was last downloaded 2 days ago/

    KevDownload.create!(created_at: 47.hours.ago)
    get repo_path(@repo)
    assert_select ".flash--warning", 0
  end

  test "repos without SBOMs point out the Default Branch but leave out the KEV warning" do
    KevDownload.delete_all
    Sbom.delete_all
    sign_in(sub: "dave-sub")

    get repo_path(@repo)

    assert_select ".flash--warning", 1
    assert_select ".flash--warning", text: /Default Branch main has no SBOM/
    assert_select ".tab", text: /SBOMs\s*0/
  end

  test "an SBOM only on another branch still leaves the Default Branch without one" do
    @sbom.update!(branch: @feature)
    sign_in(sub: "dave-sub")

    get repo_path(@repo, branch: "feature")

    assert_select ".flash--warning", text: /Default Branch main has no SBOM/
  end

  test "the project overview marks Default Branches without SBOM and warns about outdated SBOMs" do
    other = @project.repos.create!(name: "other-repo")
    other.add_branch!("main")
    @sbom.update!(vulnerability_db_updated_at: 3.days.ago)
    sign_in(sub: "dave-sub")

    get project_path(@project)

    assert_select "tr#repo_#{other.id} .chip", text: "no SBOM"
    assert_select "tr#repo_#{@repo.id} .chip", text: "no SBOM", count: 0
    assert_select ".flash--warning", text: /for 1 SBOM:/
  end

  private
    def create_sbom(branch, artifact_name, uploaded_at: 1.hour.ago, **)
      artifact = branch.repo.project.artifacts.create!(category: "cyclonedx", name: artifact_name)
      Sbom.create!(branch:, artifact:, service_account: service_accounts(:alice_ci), commit_sha: "abc", document: { "bomFormat" => "CycloneDX" },
        uploaded_at:, **)
    end
end
