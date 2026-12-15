# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- **Behaviour change:** a `None` field value (e.g. `Option::None`) used to be
  treated as a value of type `none`, so value operators (`==`, `>`, `>=`,
  `<`, `<=`, `&=`, `~=`, `imatches`, `iequals`, `contains`, `icontains`,
  `startswith`, `istartswith`, `endswith`, `iendswith`) reported it as a type
  mismatch (`IncompatibleTypes`). It now means "no value": the match is
  `false`.
  On a `None` field, `== none`, `is none` and `is some` are unchanged. A path
  missing from the event is still a `FieldNotFound` error, except below an
  `Option` that is `None`: that part of the path cannot be checked, so it
  does not match. A type mismatch between two existing values is still an
  `IncompatibleTypes` error.
  Consequences for rules:
  - a negated match on a `None` field is now `true`, so `not $a` with
    `$a: .f == 'x'` matches an event where `.f` is `None`;
  - since a type mismatch aborts the whole condition, in `$a or $b` with `$a`
    on a `None` field, `$b` was never evaluated and the rule did not match.
    Now `$a` is `false`, `$b` is evaluated, and the rule matches if `$b` is
    true.
- `is none` and `== none` on a field that has a value return `false` instead
  of an `IncompatibleTypes` error.
