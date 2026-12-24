module EnvironmentsHelper
  # The age of an environment's latest report: a gap once it is older than two days (ADR 0014), else a confirmation.
  def report_age(environment)
    if environment.stale?
      gap("Report #{pluralize(((Time.current - environment.reported_at) / 1.day).floor, "day")} old · #{l(environment.reported_at, format: :short)}")
    else
      tag.span(icon(:notice, size: 14) + "Reported #{time_ago_in_words(environment.reported_at)} ago", class: "ok")
    end
  end

  # Where the environment's product comes from: an assignment in Trivista overrides the reports (ADR 0014).
  def product_source(environment)
    if environment.assigned_to_system? then "assigned to the System in Trivista"
    elsif environment.assigned_product_id then "assigned in Trivista"
    elsif environment.reported_product_id then "named by its Environment Report"
    end
  end

  # A link to the product where the user sees it; an environment can be visible through its system alone (ADR 0019).
  def product_link(product)
    return tag.span("none", class: "muted") unless product

    Product.visible_to(Current.user).exists?(product.id) ? link_to(product.name, product, class: "name") : tag.span(product.name, class: "name")
  end
end
