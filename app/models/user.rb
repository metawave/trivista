class User < ApplicationRecord
  has_many :sessions, dependent: :destroy

  # Users come from sign-in (ADR 0017): the first one creates the user, and every one takes name, groups and the admin
  # role from the verified claims. Groups without the prefix do not exist for Trivista and are never stored; without
  # the login group there is no sign-in.
  def self.sign_in(claims)
    oidc = Rails.configuration.x.oidc
    groups = Array(claims["groups"]).select { it.start_with?(oidc.group_prefix) }
    return unless groups.include?(oidc.login_group)

    find_or_initialize_by(iss: claims.fetch("iss"), sub: claims.fetch("sub")).tap do |user|
      user.update!(name: claims["name"].presence || claims["preferred_username"], groups:, admin: groups.include?(oidc.admin_group))
    end
  end

  # The owner a user creates something as: the user, or one of the user's groups; nil for any other group (ADR 0019).
  def owner_for(group_name)
    if group_name.nil?
      Owner.create_or_find_by!(user: self)
    elsif groups.include?(group_name)
      Owner.create_or_find_by!(group_name:)
    end
  end
end
