import { Controller } from "@hotwired/stimulus"

// A <details> menu opens and closes by itself; Escape and a click outside close it too, Escape returning focus to it.
export default class extends Controller {
  escape() {
    if (!this.element.open) return
    this.element.open = false
    this.element.querySelector("summary").focus()
  }

  outside(event) {
    if (!this.element.contains(event.target)) this.element.open = false
  }
}
