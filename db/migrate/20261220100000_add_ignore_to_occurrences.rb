# Findings an Ignore-Regel takes out stay as occurrences with the rule's statement (ADR 0011).
class AddIgnoreToOccurrences < ActiveRecord::Migration[8.1]
  def change
    add_column :occurrences, :ignored, :boolean, null: false, default: false
    add_column :occurrences, :ignore_statement, :text
  end
end
