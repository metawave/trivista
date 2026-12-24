# Be sure to restart your server when you modify this file.

# Define an application-wide content security policy.
# See the Securing Rails Applications Guide for more information:
# https://guides.rubyonrails.org/security.html#content-security-policy-header

# Everything Trivista loads comes from itself (docs/security.md): the generated policy without `:https` and `:data`,
# and no base URI and no framing.
Rails.application.configure do
  config.content_security_policy do |policy|
    policy.default_src :self
    policy.object_src  :none
    policy.script_src  :self
    policy.style_src   :self
    policy.base_uri    :none
    policy.frame_ancestors :none
  end

  # A nonce per request for the importmap and Turbo's progress bar. The generated session id is empty on a first visit
  # without a session cookie, which would block the importmap of the sign-in page; Turbo compares head scripts without
  # their nonce, so a new nonce per visit does not load them again.
  config.content_security_policy_nonce_generator = ->(request) { SecureRandom.base64(16) }
  config.content_security_policy_nonce_directives = %w[script-src style-src]
end
