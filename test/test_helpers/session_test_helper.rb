module SessionTestHelper
  def sign_in_as(user)
    Current.session = user.sessions.create!

    ActionDispatch::TestRequest.create.cookie_jar.tap do |cookie_jar|
      cookie_jar.signed[:session_id] = Current.session.id
      cookies["session_id"] = cookie_jar[:session_id]
    end
  end

  def sign_out
    Current.session&.destroy!
    cookies.delete("session_id")
  end

  # Signs in through OmniAuth's test mode with these claims of the identity provider.
  def sign_in_with_oidc(sub: "alice-sub", groups: [ "trivista-users" ], **claims)
    OmniAuth.config.mock_auth[:openid_connect] = OmniAuth::AuthHash.new(provider: "openid_connect", uid: sub,
      extra: { raw_info: { "iss" => "https://idp.example.com", "sub" => sub, "groups" => groups, **claims }.compact })
    post "/auth/openid_connect"
    follow_redirect!
  end
end

ActiveSupport.on_load(:action_dispatch_integration_test) do
  include SessionTestHelper
end
