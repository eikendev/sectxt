# Changelog

All notable changes to this project are documented below.

## [0.6.0](https://github.com/eikendev/sectxt/compare/sectxtlib-v0.5.0...sectxtlib-v0.6.0) - Unreleased

### Bug Fixes

- *(sectxtlib)* [**breaking**] reject Expires values that are not RFC 3339, such as `2030-1-1T0:0:0Z` or `2030-01-01 00:00:00 UTC`

### Features

- *(sectxtlib)* [**breaking**] replace chrono with jiff: `ExpiresField::datetime`, `SecurityTxtOptions::with_now` and `SecurityTxtOptions::now` use `jiff::Timestamp`
- *(sectxtlib)* [**breaking**] add DatetimeError as the source of `ParseError::InvalidDatetime`
- *(sectxtlib)* [**breaking**] clamp Expires values past `jiff::Timestamp::MAX` (9999-12-30) to it, and read leap seconds (`:60`) as `:59`
- *(sectxtlib)* print fractional seconds in Expires without trailing zeros, such as `.5` instead of `.500`

## [0.5.0](https://github.com/eikendev/sectxt/compare/sectxtlib-v0.4.2...sectxtlib-v0.5.0) - 2026-10-31

### Bug Fixes

- export CsafField from sectxtlib

### Documentation

- fix README badges and add usage example
- *(sectxtlib)* document ParseError and options
- *(sectxtlib)* add crate docs and examples

### Features

- *(sectxtlib)* [**breaking**] report line and field in errors
- *(sectxtlib)* [**breaking**] add SecurityTxt::is_signed
- *(sectxtlib)* [**breaking**] drop PartialOrd for SecurityTxt
- [**breaking**] drop strict option, add option setters
- *(sectxtlib)* put valuable behind a feature
- *(sectxtlib)* add Clone, Eq and serde support
- *(sectxtlib)* implement Display for field types

## [0.4.2](https://github.com/eikendev/sectxt/compare/sectxtlib-v0.4.1...sectxtlib-v0.4.2) - 2026-09-20

### Bug Fixes

- require nom 8 and bound chrono to 0.4

### Features

- move workspace to Rust edition 2024

## [0.4.1](https://github.com/eikendev/sectxt/compare/sectxtlib-v0.4.0...sectxtlib-v0.4.1) - 2026-09-19

### Build

- prepare packaging for automated releases
