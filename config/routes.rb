Rails.application.routes.draw do
  resource :session, only: %i[ new destroy ]
  resource :theme, only: :update
  get "auth/openid_connect/callback" => "sessions#create"
  get "auth/failure" => "sessions#failure"

  resources :products, only: %i[ show edit update destroy ]
  resources :repos, only: :update
  resources :commits, only: :show
  resources :image_versions, only: :show
  resources :systems, only: %i[ index show edit update destroy ]
  resources :environments, only: %i[ show update ]
  resources :service_accounts, only: %i[ index new create show destroy ] do
    resources :upload_tokens, only: %i[ create destroy ]
  end

  namespace :api do
    resources :commits, only: :create
    resources :image_versions, only: :create
    resources :environment_reports, only: :create
  end

  namespace :admin do
    resources :users, only: :index do
      resource :sessions, only: :destroy, module: :users
    end
  end

  # Living styleguide of docs/design-system.md; local environments only, without sign-in.
  get "design" => "design#show" if Rails.env.local?

  # Reveal health status on /up that returns 200 if the app boots with no exceptions, otherwise 500.
  # Can be used by load balancers and uptime monitors to verify that the app is live.
  get "up" => "rails/health#show", as: :rails_health_check

  # Render dynamic PWA files from app/views/pwa/* (remember to link manifest in application.html.erb)
  # get "manifest" => "rails/pwa#manifest", as: :pwa_manifest
  # get "service-worker" => "rails/pwa#service_worker", as: :pwa_service_worker

  root "products#index"
end
