# Reporters send which image versions run in an environment, and learn what of them to upload (README: Environment
# reports).
class Api::EnvironmentReportsController < Api::BaseController
  def create
    system, environment = params.expect(:system, :environment)
    # An empty list is a report too: the environment runs nothing. Strong parameters would drop an entry that is no
    # object, and the report would then leave out what runs; such an entry fails instead.
    images = params.fetch(:images)
    unless images.is_a?(Array) && images.all?(ActionController::Parameters)
      raise ActionController::BadRequest, "images is a list of objects with image and digest"
    end

    environment = Environment.report!(service_account: @upload_token.service_account, system:, environment:,
      product: optional_name(:product), images: images.map { it.expect(:image, :digest) })
    reported = environment.reported_image_versions.with_image_version.preload(image_version: [ :image, :evaluation ]).order(:id)
    render status: environment.previously_new_record? ? :created : :ok, json: {
      url: environment_url(environment), product: environment.product&.name,
      images: reported.map { { image: it.image_name, digest: it.digest, missing: it.missing_uploads } }
    }
  end
end
