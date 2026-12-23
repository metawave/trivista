# Sign-in only via OIDC; users and their groups come from its claims (ADR 0017).
Rails.application.configure do
  config.x.oidc.group_prefix = ENV["OIDC_GROUP_PREFIX"].presence
  config.x.oidc.login_group = ENV["OIDC_LOGIN_GROUP"].presence
  config.x.oidc.admin_group = ENV["OIDC_ADMIN_GROUP"].presence

  # Without the prefix every group of the identity provider would count, so the app does not boot without it, and the
  # login and admin group must carry it. The image build precompiles assets without runtime configuration.
  unless ENV["SECRET_KEY_BASE_DUMMY"]
    oidc = config.x.oidc
    raise "OIDC_GROUP_PREFIX must be set" if oidc.group_prefix.nil?
    raise "OIDC_LOGIN_GROUP must start with OIDC_GROUP_PREFIX" unless oidc.login_group&.start_with?(oidc.group_prefix)
    raise "OIDC_ADMIN_GROUP must start with OIDC_GROUP_PREFIX" unless oidc.admin_group.nil? || oidc.admin_group.start_with?(oidc.group_prefix)
  end

  config.middleware.use OmniAuth::Builder do
    provider :openid_connect,
      issuer: ENV["OIDC_ISSUER"],
      discovery: true,
      response_type: :code,
      pkce: true,
      client_signing_alg: :RS256,
      scope: %i[openid profile groups],
      client_options: {
        identifier: ENV["OIDC_CLIENT_ID"],
        secret: ENV["OIDC_CLIENT_SECRET"],
        redirect_uri: ENV["OIDC_REDIRECT_URI"]
      }
  end
end

OmniAuth.config.logger = Rails.logger
