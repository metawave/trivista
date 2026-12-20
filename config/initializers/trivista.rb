Rails.application.configure do
  config.x.upload_rate_limit = Integer(ENV.fetch("UPLOAD_RATE_LIMIT_PER_HOUR", 120))
  config.x.occurrence_quota = Integer(ENV.fetch("OCCURRENCE_QUOTA", 5_000_000))
  config.x.sbom_limit = Integer(ENV.fetch("SBOM_LIMIT_PER_OWNER", 200))
  config.x.session_max_age = Integer(ENV.fetch("SESSION_MAX_AGE_HOURS", 8)).hours
  config.x.session_idle_timeout = Integer(ENV.fetch("SESSION_IDLE_MINUTES", 60)).minutes
  config.x.artifact_activity_window = Integer(ENV.fetch("ARTIFACT_ACTIVITY_DAYS", 30)).days
  config.x.token_max_lifetime = Integer(ENV.fetch("TOKEN_MAX_LIFETIME_DAYS", 365)).days
  config.x.max_findings_per_report = Integer(ENV.fetch("MAX_FINDINGS_PER_REPORT", 50_000))
  config.x.retention_days = Integer(ENV.fetch("RETENTION_DAYS", 90))
  raise ArgumentError, "RETENTION_DAYS must not be negative" if config.x.retention_days.negative?

  # SBOM evaluations run `trivy sbom` as a client of this trivy server (ADR 0011).
  config.x.trivy_server_url = ENV["TRIVY_SERVER_URL"].presence
  config.x.trivy_server_token = ENV["TRIVY_SERVER_TOKEN"].presence

  config.x.oidc.issuer = ENV["OIDC_ISSUER"]
  config.x.oidc.groups_claim = ENV.fetch("OIDC_GROUPS_CLAIM", "groups")
  config.x.oidc.login_group = ENV["OIDC_LOGIN_GROUP"].presence
  config.x.oidc.admin_group = ENV["OIDC_ADMIN_GROUP"].presence
  config.x.oidc.break_glass_subjects = ENV.fetch("OIDC_BREAK_GLASS_SUBJECTS", "").split(",").map(&:strip).compact_blank

  # A login group is mandatory, otherwise "public" would reach every account of the identity provider (ADR 0006).
  # Asset precompilation in the Docker build runs without runtime configuration.
  config.after_initialize do
    next if Rails.env.test? || ENV["SECRET_KEY_BASE_DUMMY"]

    raise "OIDC_LOGIN_GROUP must be set" if config.x.oidc.login_group.nil?
    next unless Rails.env.production?

    # Every SBOM evaluation needs trivy server, and one without a token answers every client (ADR 0011).
    raise "TRIVY_SERVER_URL must be set" if config.x.trivy_server_url.nil?
    raise "TRIVY_SERVER_TOKEN must be set" if config.x.trivy_server_token.nil?
  end
end
