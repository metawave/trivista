ENV["RAILS_ENV"] ||= "test"
require_relative "../config/environment"
require "rails/test_help"
require_relative "test_helpers/session_test_helper"
require_relative "test_helpers/upload_test_helper"

Rails.configuration.x.oidc.tap do |oidc|
  oidc.group_prefix = "trivista-"
  oidc.login_group = "trivista-users"
  oidc.admin_group = "trivista-admins"
end
OmniAuth.config.test_mode = true
# No test reaches NVD: the KEV catalog lists only Log4Shell, which the Trivy fixtures contain. Tests that need another
# answer swap it and restore this one.
KnownExploitedVulnerability.fetch_page = ->(_start_index) { { totalResults: 1, vulnerabilities: [ { cve: { id: "CVE-2021-44228" } } ] }.to_json }

module ActiveSupport
  class TestCase
    # Run tests in parallel with specified workers
    parallelize(workers: :number_of_processors)

    # Setup all fixtures in test/fixtures/*.yml for all tests in alphabetical order.
    fixtures :all

    # Add more helper methods to be used by all tests here...
  end
end
