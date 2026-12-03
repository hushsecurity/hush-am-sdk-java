# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial Java SDK for the Hush access manager, for Java 11 and later.
- `HushClient` for fetching secrets, authenticating with the workload's SPIFFE SVID (mTLS) or with a workload JWT exchanged for an access-manager session.
- `WorkloadTokenSource`, and `AwsTokenSource` for AWS STS `GetWebIdentityToken` tokens (needs `software.amazon.awssdk:sts` 2.39.0 or later, an optional dependency).
- Configuration from the environment: the Hush injector's variables, or `HUSH_AM_SERVER_ADDRESS`, `HUSH_AM_AUDIENCE` and `HUSH_AM_CA_FILE`.
- Static helpers on a process-wide client (`Hush.getSecret`, `Hush.getSecretField`).
