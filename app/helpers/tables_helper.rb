# Tables become stacked rows on phones (docs/design-system.md). Some browsers drop table semantics once rows are flex
# boxes, so every part states its role; a cell names itself with data-label once its column header is gone.
module TablesHelper
  # Columns are names, or [ name, options ] for the header cell.
  def stacked_table(*columns, &)
    tag.div(class: "scroll") do
      tag.table(class: "t t--stack", role: "table") do
        head = tag.tr(safe_join(columns.map { |name, options = {}| tag.th(name, scope: "col", role: "columnheader", **options) }), role: "row")
        tag.thead(head, role: "rowgroup") + tag.tbody(capture(&), role: "rowgroup")
      end
    end
  end

  def table_row(**options, &)
    tag.tr(role: "row", **options, &)
  end

  def row_header(content = nil, **options, &)
    tag.th(content, scope: "row", role: "rowheader", **options, &)
  end

  # On phones is-zero hides a zero count, is-ok a confirmation that nothing is wrong and is-none a cell with nothing
  # to say ("No change", "transitive"); gaps never hide.
  def table_cell(content = nil, label: nil, **options, &)
    tag.td(content, role: "cell", data: { label: }, **options, &)
  end

  def severity_columns(severities)
    severities.map { [ it, { class: "num" } ] }
  end

  def severity_cells(counts, severities, partial: false)
    safe_join(severities.map do |severity|
      count = counts.to_h.fetch(severity, 0)
      # A lower-bound zero stays on phones, so it keeps its letter.
      table_cell(severity_count(severity, count, partial:, letter: partial), class: [ "num", ("is-zero" if count.zero? && !partial) ])
    end)
  end
end
