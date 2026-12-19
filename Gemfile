# frozen_string_literal: true

source "https://rubygems.org"

# The floor: the version in .ruby-version, or a later 4.0.x.
ruby "~> 4.0.10"

gem "async", "~> 2.38"
gem "async-websocket"
gem "colorize"
gem "optparse"

group :development do
  # Checks Gemfile.lock against published security advisories:
  #   bundle exec bundler-audit check --update
  gem "bundler-audit", require: false
  gem "rubocop", require: false
end

group :test do
  gem "minitest"
  gem "rake"
end
