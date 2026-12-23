module ProductsHelper
  def visibility_label(product)
    case product.visibility
    when "user" then product.owner.name
    when "group" then group_chip(product.visibility_group || product.owner.group_name)
    else "all users"
    end
  end

  # A user's product can be visible to the user alone; a group's product only to its own group or all users (ADR 0019).
  def visibility_options(product)
    owner = product.owner
    [ ([ "Only #{owner.name}", "user" ] if owner.user), [ owner.user ? "Group" : "Group #{owner.group_name}", "group" ], [ "All users", "public" ] ].compact
  end
end
