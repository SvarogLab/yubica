# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and follows [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-22

### Build system 🛠️

- Raise the minor version for a breaking change before 1.0 (#22)

### CI/CD ⚙️

- Move shared workflows to v2.1 (#18)
- Open the release PR as the organisation's ci app (#20)
- Move to the shared workflows v3.2 (#24)
- Build, tag and release through the shared workflows v4.1.0 (#28)

### Fixed 🐛

- Update rust crate clap to 4.6.8 (#19)
- Update rust crate clap to 4.6.9 (#23)
- Update rust crate clap to 4.6.10 (#25)
- Update non-major (#26)
- Move off yanked serde and pin-project-lite releases (#27)

### Miscellaneous 🧹

- Update svaroglab/.github action to v3 (#21)

## [0.1.0] - 2026-11-11

### Added ✨

- Add CRL generation and CRLDistributionPoints support

### Build system 🛠️

- Accept the rsa and crypto-bigint advisories until yubikey 0.9
- Stop tracking the lockfile
- Track the lockfile and check it with cargo-deny (#10)

### CI/CD ⚙️

- Check, test and release for linux and windows on both arches (#9)

### Fixed 🐛

- Update rust crate clap to 4.6.7 (#11)
- Update rust crate thiserror to 2.0.21 (#13)
- Update tokio-tracing monorepo (#14)
- Update rust crate hex to 0.4.3 (#16)

### Miscellaneous 🧹

- Initial commit
- Apply the repository skeleton
- Let renovate update dependencies through the shared preset
- Update svaroglab/.github action to v2 (#15)
