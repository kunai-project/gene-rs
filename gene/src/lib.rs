#![deny(missing_docs)]
#![deny(unused_imports)]
#![allow(clippy::derivable_impls)]

//! # Gene - High-Performance Event Scanning and Filtering Engine
//!
//! [![Crates.io Version](https://img.shields.io/crates/v/gene?style=for-the-badge)](https://crates.io/crates/gene)
//! [![Documentation](https://img.shields.io/badge/docs-gene-blue.svg?style=for-the-badge&logo=docsdotrs)](https://docs.rs/gene)
//! [![Documentation](https://img.shields.io/badge/docs-gene_derive-purple.svg?style=for-the-badge&logo=docsdotrs)](https://docs.rs/gene_derive)
//! ![Crates.io MSRV](https://img.shields.io/crates/msrv/gene?style=for-the-badge)
//! ![Crates.io License](https://img.shields.io/crates/l/gene?style=for-the-badge&color=green)
//!
//! ## Project Overview
//!
//! **Gene** is a Rust implementation of the [original Gene project](https://github.com/0xrawsec/gene) designed
//! for high-performance event scanning and filtering. Built primarily to power the
//! [Kunai](https://github.com/kunai-project/kunai) security monitoring system, Gene provides a flexible
//! and efficient rule-based engine for processing structured log events.
//!
//! ### Purpose
//! - Embeddable security event scanning engine
//! - High-throughput log processing and filtering
//! - Rule-based detection system for security monitoring
//!
//! ### Key Technologies
//! - **Rule Format**: YAML-based rule definitions for easy authoring
//! - **Pattern Matching**: Advanced field matching with XPath-like syntax
//! - **Performance**: Optimized for low-latency, high-volume event processing
//!
//! ### Target Audience
//! - Security engineers building detection systems
//! - DevOps teams implementing log monitoring
//! - Rust developers needing event processing capabilities
//!
//! ## Installation
//!
//! Add Gene to your project:
//!
//! ```bash
//! cargo add gene
//! cargo add gene_derive
//! ```
//!
//! ### Optional Features
//!
//! | Feature | Description |
//! |---------|-------------|
//! | `uuid`  | Implements [`FieldGetter`] for [`uuid::Uuid`](https://docs.rs/uuid/latest/uuid/struct.Uuid.html), exposed as a hyphenated string |
//!
//! ```bash
//! cargo add gene --features uuid
//! ```
//!
//! ## Quickstart
//!
//! ```
//! use gene::{Compiler, Engine, Event, FieldGetter, FieldValue, FieldNameIterator};
//! use gene_derive::{Event, FieldGetter};
//!
//! // 1. Define your event structure
//! #[derive(Event, FieldGetter)]
//! #[event(id = 1, source = "syslog".into())]
//! struct LogEvent {
//!     message: String,
//!     severity: u8,
//! }
//!
//! // 2. Create compiler and load rules
//! let mut compiler = Compiler::new();
//! compiler.load_rules_from_str(
//!     r#"
//! name: high.severity
//! matches:
//!     $sev: .severity > '5'
//! condition: $sev"#
//! ).unwrap();
//!
//! // 3. Build the scanning engine
//! let mut engine = Engine::try_from(compiler).unwrap();
//!
//! // 4. Scan events
//! let event = LogEvent {
//!     message: "Critical error".to_string(),
//!     severity: 8,
//! };
//!
//! let scan_result = engine.scan(&event).unwrap();
//! if scan_result.includes_detection("high.severity") {
//!     println!("High severity event detected!");
//! }
//! ```
//!
//! ## Core Concepts
//!
//! | Concept | Description |
//! |---------|-------------|
//! | **Events** | Structured data representing log entries or system events |
//! | **Rules** | Pattern matching and condition evaluation definitions |
//! | **Matches** | Field extraction and pattern matching expressions |
//! | **Conditions** | Boolean logic combining match results |
//! | **Decisions** | Include/exclude logic for scan results |
//! | **Templates** | Dynamic rule configuration through variable substitution |
//!
//! ## Rule Format
//!
//! Gene uses YAML for rule definitions, providing a clean and structured format:
//!
//! ```yaml
//! name: mimic.kthread
//! meta:
//!     tags: [ 'os:linux' ]
//!     attack: [ T1036 ]
//!     authors: [ 0xrawsec ]
//!     comments:
//!         - tries to catch binaries masquerading kernel threads
//! match-on:
//!     events:
//!         kunai: [1,2]  # Match specific event types
//! matches:
//!     $task_is_kthread: .info.task.flags &= '0x200000'
//!     $kthread_names: .info.task.name ~= '^(kworker)'
//! condition: not $task_is_kthread and $kthread_names
//! severity: 10
//! ```
//!
//! ### Rule Components
//!
//! - **`name`**: Unique rule identifier
//! - **`type`**: `detection` (default) or `filter`
//! - **`decision`**: `include` (default) or `exclude` matching events
//! - **`meta`**: Metadata including tags, attack IDs, authors
//! - **`params`**: Miscellaneous parameters (e.g. `disable`)
//! - **`match-on`**: Event type filtering
//! - **`matches`**: Field extraction and pattern matching
//! - **`condition`**: Boolean logic for detection
//! - **`severity`**: Numerical severity level
//!
//! ## Features
//!
//! ### Flexible Matching
//! - Dot-path field access (`.field.subfield`)
//! - Regular expression support (`~=` or `matches` operator, `imatches` for case-insensitive)
//! - Flag test (`&=` operator)
//! - Comparison operators (`==`, `<`, `<=`, `>`, `>=`)
//! - Case-insensitive string equality (`iequals` operator, ASCII letters only)
//! - Substring search (`contains` operator, `icontains` for ASCII case-insensitive)
//! - Prefix and suffix search (`startswith` and `endswith` operators, `istartswith` and `iendswith` for ASCII case-insensitive)
//!   - in `i…` operators, non-ASCII cased letters (e.g. `'É'`) are rejected: use `imatches`
//!
//! ### Arrays and Binders
//!
//! Array items are matched through a binder: a lowercase letter in brackets
//! (`[i]`) naming one element of the array it follows. Operands using the same
//! binder are evaluated on the same element; the rule matches if some choice of
//! elements makes the condition true.
//!
//! ```yaml
//! matches:
//!     $sha256: .file.hashes[i].algorithm_id == 3
//!     $known: .file.hashes[i].value == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
//! condition: $sha256 and $known
//! ```
//!
//! - Different letters may designate the same element: `[i]` and `[j]` on the
//!   same array try every pair of elements.
//! - Each binder multiplies the work by the size of its array: with two
//!   binders on arrays of 100 elements, the condition may run 10 000 times
//!   per event. Array sizes come from the events, so keep binders few.
//! - A binder applies to one array only: the same letter on two different
//!   arrays is a `BinderConflict` error.
//! - A path takes at most one binder (`.a[i].b[j]` is rejected), and binders
//!   are not allowed in field comparisons (`@.field`).
//! - A path must not go through an array without a binder, whatever the array
//!   holds: `.file.hashes.value` is an `UnboundArray` error (write
//!   `.file.hashes[i].value`), and so is `.procs.hashes[i]` if `.procs` is an
//!   array (bind `.procs[i]` instead).
//! - `not` applies to the chosen element: `not $known` means "some hash is not
//!   that value, or there is no hash", not "no hash has that value".
//! - An empty array binds no element: its operands are `false`, the rest of
//!   the condition is still evaluated. An array below a `None` option is
//!   treated as empty. A missing array is a `FieldNotFound` error.
//! - An element lacking the bound field is skipped; `FieldNotFound` is raised
//!   only if no element could be evaluated.
//! - On an array field without a binder, only `is some`, `is none` and
//!   `== none` apply; other operators give `IncompatibleTypes`
//!   (`.ips ~= 'x'` must be written `.ips[i] ~= 'x'`). The same goes for an
//!   array nested in a bound element (`.groups[i].privileges`).
//!
//! ### Advanced Capabilities
//! - **Rule Dependencies**: Chain rules together for complex detection logic
//! - **Metadata Support**: Rich metadata including MITRE ATT&CK mappings

mod event;
pub use event::{Event, FieldGetter, FieldNameIterator};

pub mod rules;
pub use rules::Rule;

mod engine;
pub use engine::*;

pub mod values;
pub use values::FieldValue;

mod paths;
pub use paths::{Segment, XPath};

mod raw_path;
pub use gene_encoding::escape_invalid_utf8;
pub use raw_path::RawPath;

mod template;
pub use template::Templates;

mod compiler;
pub use compiler::{Compiler, Error as CompilerError, MAX_DEPENDENCY_DEPTH};

mod map;
