class ApplicationController < ActionController::Base
  include Authentication
  # Only allow modern browsers supporting webp images, web push, badges, import maps, CSS nesting, and CSS :has.
  allow_browser versions: :modern

  # Changes to the importmap will invalidate the etag for HTML responses
  stale_when_importmap_changes

  # Back after signing out asks the server instead of showing a signed-in page from the browser's caches
  # (docs/security.md).
  before_action :no_store

  private
    # What runs in a visible environment is visible, but not its history (ADR 0019): a predecessor the user does not
    # see is left out of the loaded records, as if there were none, so that no diff, link or base OS change shows it.
    def drop_invisible_predecessors(records)
      return if records.empty?

      visible = records.first.class.visible_to(Current.user).where(id: records.filter_map(&:predecessor_id)).ids
      records.each { it.association(:predecessor).target = nil unless visible.include?(it.predecessor_id) }
    end
end
