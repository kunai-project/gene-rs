<!-- logo has to be full url to work in crates.io -->
<div align="center"><img src="https://raw.githubusercontent.com/kunai-project/gene-rs/refs/heads/main/assets/logo.svg" width="250"/></div>

<!-- cargo-rdme start -->

# Gene - High-Performance Event Scanning and Filtering Engine

[![Crates.io Version](https://img.shields.io/crates/v/gene?style=for-the-badge)](https://crates.io/crates/gene)
[![Documentation](https://img.shields.io/badge/docs-gene-blue.svg?style=for-the-badge&logo=docsdotrs)](https://docs.rs/gene)
[![Documentation](https://img.shields.io/badge/docs-gene_derive-purple.svg?style=for-the-badge&logo=docsdotrs)](https://docs.rs/gene_derive)
![Crates.io MSRV](https://img.shields.io/crates/msrv/gene?style=for-the-badge)
![Crates.io License](https://img.shields.io/crates/l/gene?style=for-the-badge&color=green)

## Project Overview

**Gene** is a Rust implementation of the [original Gene project](https://github.com/0xrawsec/gene) designed
for high-performance event scanning and filtering. Built primarily to power the
[Kunai](https://github.com/kunai-project/kunai) security monitoring system, Gene provides a flexible
and efficient rule-based engine for processing structured log events.

### Purpose
- Embeddable security event scanning engine
- High-throughput log processing and filtering
- Rule-based detection system for security monitoring

### Key Technologies
- **Rule Format**: YAML-based rule definitions for easy authoring
- **Pattern Matching**: Advanced field matching with XPath-like syntax
- **Performance**: Optimized for low-latency, high-volume event processing

### Target Audience
- Security engineers building detection systems
- DevOps teams implementing log monitoring
- Rust developers needing event processing capabilities

## Installation

Add Gene to your project:

```bash
cargo add gene
cargo add gene_derive
```

### Optional Features

| Feature | Description |
|---------|-------------|
| `uuid`  | Implements [`FieldGetter`](https://docs.rs/gene/latest/gene/event/trait.FieldGetter.html) for [`uuid::Uuid`](https://docs.rs/uuid/latest/uuid/struct.Uuid.html), exposed as a hyphenated string |

```bash
cargo add gene --features uuid
```

## Quickstart

```rust
use gene::{Compiler, Engine, Event, FieldGetter, FieldValue, FieldNameIterator};
use gene_derive::{Event, FieldGetter};

// 1. Define your event structure
#[derive(Event, FieldGetter)]
#[event(id = 1, source = "syslog".into())]
struct LogEvent {
    message: String,
    severity: u8,
}

// 2. Create compiler and load rules
let mut compiler = Compiler::new();
compiler.load_rules_from_str(
    r#"
name: high.severity
matches:
    $sev: .severity > '5'
condition: $sev"#
).unwrap();

// 3. Build the scanning engine
let mut engine = Engine::try_from(compiler).unwrap();

// 4. Scan events
let event = LogEvent {
    message: "Critical error".to_string(),
    severity: 8,
};

let scan_result = engine.scan(&event).unwrap();
if scan_result.includes_detection("high.severity") {
    println!("High severity event detected!");
}
```

## Core Concepts

| Concept | Description |
|---------|-------------|
| **Events** | Structured data representing log entries or system events |
| **Rules** | Pattern matching and condition evaluation definitions |
| **Matches** | Field extraction and pattern matching expressions |
| **Conditions** | Boolean logic combining match results |
| **Decisions** | Include/exclude logic for scan results |
| **Templates** | Dynamic rule configuration through variable substitution |

## Rule Format

Gene uses YAML for rule definitions, providing a clean and structured format:

```yaml
name: mimic.kthread
meta:
    tags: [ 'os:linux' ]
    attack: [ T1036 ]
    authors: [ 0xrawsec ]
    comments:
        - tries to catch binaries masquerading kernel threads
match-on:
    events:
        kunai: [1,2]  # Match specific event types
matches:
    $task_is_kthread: .info.task.flags &= '0x200000'
    $kthread_names: .info.task.name ~= '^(kworker)'
condition: not $task_is_kthread and $kthread_names
severity: 10
```

### Rule Components

- **`name`**: Unique rule identifier
- **`type`**: `detection` (default) or `filter`
- **`decision`**: `include` (default) or `exclude` matching events
- **`meta`**: Metadata including tags, attack IDs, authors
- **`params`**: Miscellaneous parameters (e.g. `disable`)
- **`match-on`**: Event type filtering
- **`matches`**: Field extraction and pattern matching
- **`condition`**: Boolean logic for detection
- **`severity`**: Numerical severity level

## Features

### Flexible Matching
- Dot-path field access (`.field.subfield`)
- Regular expression support (`~=` or `matches` operator, `imatches` for case-insensitive)
- Flag test (`&=` operator)
- Comparison operators (`==`, `<`, `<=`, `>`, `>=`)
- Case-insensitive string equality (`iequals` operator, ASCII letters only)
- Substring search (`contains` operator, `icontains` for ASCII case-insensitive)
- Prefix and suffix search (`startswith` and `endswith` operators, `istartswith` and `iendswith` for ASCII case-insensitive)
  - in `i…` operators, non-ASCII cased letters (e.g. `'É'`) are rejected: use `imatches`

### Arrays and Binders

Array items are matched through a binder: a lowercase letter in brackets
(`[i]`) naming one element of the array it follows. Operands using the same
binder are evaluated on the same element; the rule matches if some choice of
elements makes the condition true.

```yaml
matches:
    $sha256: .file.hashes[i].algorithm_id == 3
    $known: .file.hashes[i].value == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
condition: $sha256 and $known
```

- Different letters may designate the same element: `[i]` and `[j]` on the
  same array try every pair of elements.
- Each binder multiplies the work by the size of its array: with two
  binders on arrays of 100 elements, the condition may run 10 000 times
  per event. Array sizes come from the events, so keep binders few.
- A binder applies to one array only: the same letter on two different
  arrays is a `BinderConflict` error.
- A path takes at most one binder (`.a[i].b[j]` is rejected), and binders
  are not allowed in field comparisons (`@.field`).
- A path must not go through an array without a binder, whatever the array
  holds: `.file.hashes.value` is an `UnboundArray` error (write
  `.file.hashes[i].value`), and so is `.procs.hashes[i]` if `.procs` is an
  array (bind `.procs[i]` instead).
- `not` applies to the chosen element: `not $known` means "some hash is not
  that value, or there is no hash", not "no hash has that value".
- An empty array binds no element: its operands are `false`, the rest of
  the condition is still evaluated. An array below a `None` option is
  treated as empty. A missing array is a `FieldNotFound` error.
- An element lacking the bound field is skipped; `FieldNotFound` is raised
  only if no element could be evaluated.
- On an array field without a binder, only `is some`, `is none` and
  `== none` apply; other operators give `IncompatibleTypes`
  (`.ips ~= 'x'` must be written `.ips[i] ~= 'x'`). The same goes for an
  array nested in a bound element (`.groups[i].privileges`).

### Advanced Capabilities
- **Rule Dependencies**: Chain rules together for complex detection logic
- **Metadata Support**: Rich metadata including MITRE ATT&CK mappings

<!-- cargo-rdme end -->

## Performance

Scanning real Windows events with 123 real detection rules
(`cargo bench -p gene --bench engine_benchmark -- scan-with`):

```text
scan-throughput/scan-with-123-rules
    time:   [93.405 ms 93.532 ms 93.699 ms]
    thrpt:  [2.6394 GiB/s 2.6441 GiB/s 2.6477 GiB/s]
```

Measured at commit [`b0b692f`](https://github.com/kunai-project/gene-rs/commit/b0b692f) on an Intel Core Ultra X7 358H. Throughput is
computed over the size of the JSON-encoded events, but events are deserialized
before the measurement, so parsing time is not included. Scan cost grows with
the number and complexity of rules.

## Contributing

- Report issues on [GitHub](https://github.com/kunai-project/gene-rs/issues)
- Submit pull requests with clear descriptions
- Follow Rust API guidelines and documentation standards
- Maintain `cargo test` and `cargo clippy` cleanliness

## License

Gene is licensed under the **GPL-3.0** - see the `LICENSE` file for details.
