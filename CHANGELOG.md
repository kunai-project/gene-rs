# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Binders to match array items: `[x]`, one lowercase letter, names one
  element of the array it follows (`.file.hashes[i].value == 'abc'`).
  Operands using the same binder are evaluated on the same element; the rule
  matches if some choice of elements makes the condition true. An empty array
  binds no element: its operands are `false`, the rest of the condition is
  still evaluated; an array below a `None` option is treated as empty.
  A path takes at most one binder, and binders are not
  allowed in field comparisons (`@.field`).
- `CompileError::BinderConflict`: the same binder follows different arrays in
  two operands.
- `matcher::Error::UnboundArray`: a path goes through an array without a
  binder (`.file.hashes.value`, or `.procs.hashes[i]` with `.procs` an
  array).
- `Segment` (`Name` or `Binder`), exported from the crate root.
- `FieldGetter` for any `Vec<T>` whose items implement `FieldGetter` (vectors
  of structs, `Vec<IpAddr>`, `Vec<usize>`, `Vec<Option<T>>`, …), instead of a
  fixed list of item types.
- `FieldNameIterator` implements `Debug`, `Clone` and `Copy`.

### Changed

- **Breaking:** `XPath::segments` and `XPath::iter_segments` return
  `Segment`s instead of `String`s.
- **Breaking:** `FieldNameIterator` is built from `&[Segment]` instead of
  `&[String]` (`From<&[String]>` is removed).
- **Breaking:** `XPath::parse` (and `FromStr`) reject trailing input: `.a.b!`
  used to parse as `.a.b`, it is now an error.
- **Breaking:** `CompileError` and `matcher::Error` have new variants
  (`BinderConflict`, `UnboundArray`); an exhaustive `match` on them needs new
  arms.
- **Breaking:** array items are matched through binders only. On an array
  field, operators used to be tried on each element (`.ips ~= 'x'` matched if
  one element matched); now only `is some`, `is none` and `== none` apply to
  an array field, every other operator (`contains` and `icontains` included)
  gives `IncompatibleTypes`. A path through an array
  (`.file.hashes.value == 'x'`) used to match on any element; it is now an
  `UnboundArray` error. Rewrite such matches with a binder:
  `.ips ~= 'x'` → `.ips[i] ~= 'x'`,
  `.file.hashes.value == 'x'` → `.file.hashes[i].value == 'x'`.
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
