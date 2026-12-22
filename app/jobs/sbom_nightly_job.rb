# The nightly run of the SBOM evaluation (Sbom::Evaluation, ADR 0011).
class SbomNightlyJob < ApplicationJob
  def perform
    Sbom.evaluate_nightly
  end
end
