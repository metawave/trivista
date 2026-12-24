class ApplicationRecord < ActiveRecord::Base
  primary_abstract_class

  # Rows the nightly run deletes in one transaction (ADR 0015).
  BATCH_SIZE = 1000

  # Deletes the records of this relation in batches, each in a transaction that locks them first and then deletes
  # those the relation still holds (AGENTS.md: re-check under the lock): one that an upload started to use meanwhile
  # stays, and an upload that would use one after it is locked fails on the foreign key instead of losing data.
  def self.delete_in_batches
    relation = all
    in_batches(of: BATCH_SIZE) do |batch|
      transaction { relation.where(id: unscoped.where(id: batch.ids).lock.ids).delete_all }
    end
  end
end
