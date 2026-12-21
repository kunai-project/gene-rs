//! Rule definitions and compilation for the Gene event scanning engine.
//!
//! This module provides the core types and functionality for defining, compiling,
//! and executing rules that match and filter events. It includes:
//!
//! - Rule definitions with match expressions and conditions
//! - Decision system for include/exclude logic
//! - Rule types (detection, filter, dependency)
//! - Metadata and parameter support
//! - Compilation pipeline for rule optimization
//!
//! # Key Types
//!
//! - [`Rule`]: Source rule definition in YAML format
//! - [`CompiledRule`]: Optimized, executable (by the engine) rule representation
//! - [`Decision`]: Include/exclude decision enum
//! - [`Type`]: Rule type enum (detection, filter, dependency)
//! - [`struct@Error`]: Rule compilation and processing errors

use self::{
    attack::AttackId,
    condition::{Condition, Operands},
    matcher::Match,
};
use crate::{engine::ScanContext, map::deserialize_uk_hashmap, template::Templates, Event};

use lazy_static::lazy_static;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io,
    str::FromStr,
};
use thiserror::Error;

// publish modules
mod condition;
// used to parse path
pub(crate) mod matcher;

pub use condition::ParseError as ConditionParseError;
pub use matcher::{Error as MatchError, ParseError as MatchParseError};

/// Maximum severity value for rules.
///
/// This constant defines the upper bound for rule severity values in the engine.
/// Severity values are used to prioritize and categorize detected events, with
/// higher values indicating more severe or important detections.
///
/// The severity scale ranges from 0 to this maximum value (inclusive). When multiple
/// rules match an event, their severity values are summed but bounded by this maximum.
pub const MAX_SEVERITY: u8 = 10;

pub(crate) fn bound_severity(sev: u8) -> u8 {
    core::cmp::min(sev, MAX_SEVERITY)
}

lazy_static! {
    static ref ATTACK_ID_RE: Regex = Regex::new(r"^[A-Za-z]+[0-9]+(\.[0-9]+)?$").unwrap();
}

mod attack {
    use super::{CompileError, ATTACK_ID_RE};

    #[derive(Hash)]
    pub(crate) struct AttackId(String);

    impl AttackId {
        pub(crate) fn parse<S: AsRef<str>>(s: S) -> Result<Self, CompileError> {
            let s = s.as_ref();
            if !ATTACK_ID_RE.is_match(s) {
                return Err(CompileError::InvalidAttackId(s.into()));
            }
            Ok(Self(s.to_uppercase()))
        }
    }

    impl From<AttackId> for String {
        fn from(value: AttackId) -> Self {
            value.0
        }
    }
}

/// Represents the type of [`Rule`]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Type {
    /// Use it to encode detection information.
    /// Rule will be used to update [crate::ScanResult]
    Detection,
    /// Use this type for rules to filter in/out
    /// events. Only `actions` section of the rule will
    /// be used to update [crate::ScanResult].
    Filter,
    /// Use this type if the rule does not aim at being
    /// matched directly but is always used as dependency.
    /// Rule will NEVER be used to update [crate::ScanResult]
    Dependency,
}

impl Default for Type {
    fn default() -> Self {
        Self::Detection
    }
}

/// Decision determining whether a rule should include or exclude matching events.
///
/// The `Decision` enum controls how rules affect scan results when they match:
///
/// - `Include`: Matching events are added to the scan result (default behavior)
/// - `Exclude`: Matching events are excluded from the scan result
///
/// # Serialization
///
/// This enum serializes to lowercase strings: `"include"` and `"exclude"`.
///
/// # Examples
///
/// ```yaml
/// # Explicit include (same as default)
/// name: example.include
/// decision: include
/// matches:
///     $a: .field == "value"
/// condition: $a
///
/// # Explicit exclude
/// name: example.exclude
/// decision: exclude
/// matches:
///     $a: .field == "bad_value"
/// condition: $a
/// ```
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Include matching events in the scan result.
    ///
    /// When a rule with this decision matches, the event is added to the scan
    /// result.
    Include,

    /// Exclude matching events from the scan result.
    ///
    /// When a rule with this decision matches, the event is excluded from the
    /// scan result.
    Exclude,
}

impl Default for Decision {
    /// Returns the default decision type.
    ///
    /// The default is `Decision::Include`, meaning rules without an explicit
    /// decision field will include matching events in scan results.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use gene::rules::Decision;
    ///
    /// let decision = Decision::default();
    /// assert!(matches!(decision, Decision::Include));
    /// ```
    fn default() -> Self {
        Self::Include
    }
}

impl Decision {
    /// Returns `true` if this is an include decision.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use gene::rules::Decision;
    ///
    /// let decision = Decision::Include;
    /// assert!(decision.is_include());
    ///
    /// let decision = Decision::Exclude;
    /// assert!(!decision.is_include());
    /// ```
    #[inline]
    pub fn is_include(&self) -> bool {
        matches!(self, Self::Include)
    }

    /// Returns `true` if this is an exclude decision.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use gene::rules::Decision;
    ///
    /// let decision = Decision::Exclude;
    /// assert!(decision.is_exclude());
    ///
    /// let decision = Decision::Include;
    /// assert!(!decision.is_exclude());
    /// ```
    #[inline]
    pub fn is_exclude(&self) -> bool {
        matches!(self, Self::Exclude)
    }
}

/// Metadata attributes of a rule
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    /// free text tags associated to the rule
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<HashSet<String>>,
    /// [MITRE ATT&CK](https://attack.mitre.org/) ids concerned by this rule
    /// This is not a free-text field, when the rule compiles a format checking
    /// made on the ids.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attack: Option<HashSet<String>>,
    /// authors of the rule
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authors: Option<Vec<String>>,
    /// any comment
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comments: Option<Vec<String>>,
}

/// Miscellaneous parameters of the rule
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// whether to disable the rule or not
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable: Option<bool>,
}

/// Defines on which kind of events the rule must match
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchOn {
    /// A map where **keys** are event sources
    /// and **values** are sets of event ids corresponding to that
    /// source. The rule will apply to any event matching
    /// **one** of the source and **one** of its associated event id.
    /// To match all events from a source just leave an empty set of
    /// event ids.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<HashMap<String, HashSet<i64>>>,
}

/// Structure defining rule loadable in the [`Engine`](crate::Engine)
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Name of the rule.
    ///
    /// A unique identifier for the rule used for referencing and debugging.
    pub name: String,

    /// Type of the rule.
    ///
    /// Determines the rule's behavior in the engine. When `None`, defaults to
    /// [`Type::Detection`]. See [`Type`] enum for available variants.
    #[serde(rename = "type")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ty: Option<Type>,

    /// Decision for how this rule affects scan results.
    ///
    /// Controls whether matching events are included or excluded. When `None`,
    /// defaults to [`Decision::Include`]. See [`Decision`] enum for details.
    pub decision: Option<Decision>,

    /// Metadata associated with the rule.
    ///
    /// Contains additional information such as tags, attack IDs, authors, and
    /// comments. Used for categorization, attribution, and documentation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,

    /// Miscellaneous parameters for the rule.
    ///
    /// Currently supports disabling rules via the `disable` parameter.
    /// When `None`, all parameters use their default values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Params>,

    /// Directives controlling which events this rule applies to.
    ///
    /// Specifies event sources and IDs that this rule should match against.
    /// When `None`, the rule applies to all events.
    #[serde(rename = "match-on")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_on: Option<MatchOn>,

    /// Field matching expressions for the rule.
    ///
    /// Maps operand names to matching expressions that extract and compare
    /// field values from events. Operand names must start with `$`.
    /// When `None`, the rule matches all events.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "deserialize_uk_hashmap")]
    pub matches: Option<HashMap<String, String>>,

    /// Condition determining when this rule triggers.
    ///
    /// Specifies how the match operands should be combined using logical
    /// operators. Common values include `all of them`, `any of them`, or
    /// custom operand combinations. When `None`, condition is always true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,

    /// Severity level for events matching this rule.
    ///
    /// Numerical value from 0 to [`MAX_SEVERITY`] indicating the importance
    /// or severity of detected events. Higher values indicate more severe events.
    /// When `None`, defaults to 0. Multiple matching rules' severities are summed
    /// and bounded by [`MAX_SEVERITY`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<u8>,

    /// Actions to take when this rule triggers.
    ///
    /// Set of strings representing actions that should be performed when the
    /// rule matches an event. Actions are used by external systems to determine
    /// what responses or notifications should be generated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<HashSet<String>>,
}

impl Rule {
    /// Deserializes rules from a YAML reader.
    ///
    /// Reads and parses YAML rule definitions from the provided reader, returning
    /// a vector of results. Each result is either a successfully parsed `Rule` or
    /// a `serde_yaml::Error` indicating what went wrong during deserialization.
    ///
    /// This method is useful for loading rules from files or other I/O sources.
    #[inline]
    pub fn deserialize_reader<R: io::Read>(r: R) -> Vec<Result<Self, serde_yaml::Error>> {
        serde_yaml::Deserializer::from_reader(r)
            .map(Rule::deserialize)
            .collect()
    }

    /// Returns `true` if this rule is disabled.
    ///
    /// Checks the rule's parameters for a `disable` flag. Returns `false` if the
    /// parameter is not set or if the rule has no parameters. Disabled rules are
    /// skipped during engine processing.
    #[inline]
    pub fn is_disabled(&self) -> bool {
        self.params
            .as_ref()
            .and_then(|p| p.disable)
            .unwrap_or_default()
    }

    /// Applies templates to this rule.
    ///
    /// Replaces template placeholders in the rule's match expressions with actual
    /// values from the provided templates. This allows for rule reuse and parameterization.
    /// Returns the modified rule with templates applied.
    ///
    /// # Notes
    ///
    /// This method consumes `self` and returns a new rule with templates applied.
    /// Template replacement is performed in-place on the rule's match expressions.
    #[inline]
    pub fn apply_templates(mut self, templates: &Templates) -> Self {
        templates.replace(&mut self);
        self
    }

    // build filter for events to include (positive values in
    // `match-on` section)
    fn build_include_events(
        filters: &HashMap<String, HashSet<i64>>,
    ) -> hashbrown::HashMap<String, hashbrown::HashSet<i64>> {
        let mut inc = hashbrown::HashMap::new();
        for (source, events) in filters {
            let events = events
                .iter()
                .filter(|&&id| id >= 0)
                .cloned()
                .collect::<hashbrown::HashSet<i64>>();
            if !events.is_empty() {
                inc.insert(source.clone(), events);
            }
        }
        inc
    }

    // build filter for events to exclude (negative values in
    // `match-on` section)
    fn build_exclude_events(
        filters: &HashMap<String, HashSet<i64>>,
    ) -> hashbrown::HashMap<String, hashbrown::HashSet<i64>> {
        let mut excl = hashbrown::HashMap::new();
        for (source, events) in filters {
            let events = events
                .iter()
                .filter(|&&id| id < 0)
                .map(|id| id.abs())
                .collect::<hashbrown::HashSet<i64>>();
            if !events.is_empty() {
                excl.insert(source.clone(), events);
            }
        }
        excl
    }

    #[inline]
    /// Compiles this rule into an executable form.
    ///
    /// Transforms the rule definition into a `CompiledRule` that can be executed
    /// by the engine. This process includes:
    /// - Validating the rule structure and syntax
    /// - Parsing match expressions and conditions
    /// - Setting up attack ID validation and metadata
    /// - Resolving rule dependencies
    /// - Applying default values where necessary
    ///
    /// # Errors
    ///
    /// Returns `Error` if the rule contains invalid syntax, references non-existent
    /// dependent rules, uses malformed attack IDs, or has other compilation issues.
    /// The error will include the rule name for context.
    ///
    /// # Notes
    ///
    /// This method consumes `self` and returns either the compiled rule or an error.
    /// The compilation process ensures that only valid, executable rules are loaded
    /// into the engine.
    pub fn compile_into(self) -> Result<CompiledRule, Error> {
        let name = self.name.clone();
        let filters = self.match_on.and_then(|mo| mo.events).unwrap_or_default();

        // to wrap error with rule name
        || -> Result<CompiledRule, CompileError> {
            let mut c = CompiledRule {
                name: self.name,
                ty: self.ty.unwrap_or_default(),
                decision: self.decision.unwrap_or_default(),
                depends: hashbrown::HashSet::new(),
                dep_state_idx: None,
                max_depth: 0,
                tags: HashSet::new(),
                attack: HashSet::new(),
                include_events: Self::build_include_events(&filters),
                exclude_events: Self::build_exclude_events(&filters),
                condition: Condition::default(),
                severity: bound_severity(self.severity.unwrap_or_default()),
                actions: self.actions.unwrap_or_default(),
            };

            // populating attack
            if let Some(meta) = self.meta {
                // setting tags
                c.tags = meta.tags.unwrap_or_default();

                // setting attack ids
                if let Some(attack) = meta.attack {
                    // we make sure attack id is correct
                    for r in attack.iter().map(AttackId::parse) {
                        c.attack.insert(r?.into());
                    }
                }
            }

            let operands = Operands::compile(self.matches.unwrap_or_default())?;
            c.condition =
                Condition::parse(self.condition.as_deref().unwrap_or_default(), operands)?;

            // we update the list of dependent rules
            for m in c.condition.operands().matches() {
                if let Match::Rule(r) = m {
                    c.depends.insert(r.rule_name().into());
                }
            }

            Ok(c)
        }()
        .map_err(|e| Error {
            rule: name,
            kind: ErrorKind::Compile(e),
        })
    }
}

impl FromStr for Rule {
    type Err = serde_yaml::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        serde_yaml::from_str(s)
    }
}

#[derive(Debug, Default, Clone)]
/// Compiled form of a rule ready for execution by the engine.
///
/// This struct represents a rule that has been parsed, validated, and compiled
/// into an executable form. It contains all the information needed for the engine
/// to efficiently evaluate the rule against events, including parsed match expressions,
/// compiled conditions, and optimized data structures.
///
/// `CompiledRule` is created by the [`Rule::compile_into()`] method and is the internal
/// representation used by the engine during scanning. Unlike the source [`Rule`],
/// this compiled form is optimized for performance and contains resolved references.
///
/// # Performance Characteristics
///
/// The compiled form uses optimized data structures:
/// - `HashSet` for O(1) lookups of tags, attack IDs, and actions
/// - Condition operands resolved to indexes at compile time
/// - Pre-parsed conditions for faster evaluation
/// - Event filtering maps for quick event matching checks
///
/// This optimization enables the engine to process events efficiently even with
/// large numbers of loaded rules.
pub struct CompiledRule {
    pub(crate) name: String,
    pub(crate) ty: Type,
    pub(crate) decision: Decision,
    pub(crate) depends: hashbrown::HashSet<String>,
    pub(crate) tags: HashSet<String>,
    pub(crate) attack: HashSet<String>,
    pub(crate) include_events: hashbrown::HashMap<String, hashbrown::HashSet<i64>>,
    pub(crate) exclude_events: hashbrown::HashMap<String, hashbrown::HashSet<i64>>,
    pub(crate) condition: condition::Condition,
    pub(crate) severity: u8,
    pub(crate) actions: HashSet<String>,
    // index of this rule's memoized state in ScanContext::dep_states, set by the
    // engine once a rule depends on it, shared by all its dependents
    pub(crate) dep_state_idx: Option<usize>,
    pub(crate) max_depth: usize,
}

/// Error types that can occur during rule processing and compilation.
///
/// Every error carries the name of the rule it occurred in, and its
/// [`ErrorKind`]. Errors in a dependency are chained: the kind of the
/// depending rule's error wraps the dependency's error.
#[derive(Debug, Clone, Error, PartialEq)]
#[error("rule={rule} {kind}")]
pub struct Error {
    /// Name of the rule the error occurred in.
    pub rule: String,
    /// What went wrong.
    pub kind: ErrorKind,
}

/// The kinds of errors that can occur when compiling or evaluating a rule.
#[derive(Debug, Clone, Error, PartialEq)]
pub enum ErrorKind {
    /// Error while compiling a rule.
    #[error("{0}")]
    Compile(#[from] CompileError),

    /// Error while evaluating a rule against an event, such as type
    /// mismatches, missing fields, or failing dependencies.
    #[error("{0}")]
    Eval(#[from] matcher::Error),
}

/// The kinds of errors that can occur when compiling a rule.
#[derive(Debug, Clone, Error, PartialEq)]
pub enum CompileError {
    /// Malformed ATT&CK id in the rule metadata.
    #[error("invalid attack id: {0}")]
    InvalidAttackId(String),

    /// Operand name not starting with `$`.
    #[error("operand must start with $, try with ${0}")]
    InvalidOperand(String),

    /// Syntax error or invalid pattern in a match expression.
    #[error("{0}")]
    Match(#[from] matcher::ParseError),

    /// Syntax error in the condition, or reference to an undefined operand.
    #[error("{0}")]
    Condition(#[from] condition::ParseError),

    /// A binder follows different arrays in two operands.
    #[error("binder [{binder}] follows different arrays in {first} and {second}")]
    BinderConflict {
        /// The binder's letter.
        binder: char,
        /// First operand using the binder.
        first: String,
        /// Operand using the binder on another array.
        second: String,
    },
}

impl TryFrom<Rule> for CompiledRule {
    type Error = Error;
    fn try_from(r: Rule) -> Result<Self, Self::Error> {
        r.compile_into()
    }
}

impl CompiledRule {
    /// Iterates over the rule's `rule(name)` operands.
    #[inline]
    pub(crate) fn rule_deps_mut(&mut self) -> impl Iterator<Item = &mut matcher::RuleMatch> {
        self.condition
            .operands_mut()
            .matches_mut()
            .filter_map(|m| match m {
                Match::Rule(dep) => Some(dep),
                _ => None,
            })
    }

    #[inline]
    pub(crate) fn match_event<E>(
        &self,
        event: &E,
        ctx: Option<&mut ScanContext<'_, E>>,
    ) -> Result<bool, Error>
    where
        E: for<'e> Event<'e>,
    {
        self.condition
            .compute_for_event(event, ctx)
            .map_err(|e| Error {
                rule: self.name.clone(),
                kind: ErrorKind::Eval(e),
            })
    }

    #[inline]
    pub(crate) fn can_match_on<S: AsRef<str>>(&self, src: S, id: i64) -> bool {
        // we have no filter at all
        if self.include_events.is_empty() && self.exclude_events.is_empty() {
            return true;
        }

        // explicit event excluding logic
        let opt_exclude = self.exclude_events.get(src.as_ref());
        if let Some(exclude) = opt_exclude {
            // we definitely want to exclude that event
            if exclude.contains(&id) {
                return false;
            }
        }

        let opt_include = self.include_events.get(src.as_ref());
        // we include if we have no include filter for this source
        // but we have an exclude filter (that didn't match)
        if opt_include.is_none() && opt_exclude.is_some() {
            return true;
        }

        // we return result of lookup in include filter if there is one
        if let Some(include) = opt_include {
            return include.contains(&id);
        }

        // default we cannot match on event
        false
    }

    /// Gives a read only access to the rule's name
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Gives a read only access to the rule's severity
    pub fn severity(&self) -> u8 {
        self.severity
    }

    /// Returns true if the rule is [`Type::Filter`]
    #[inline]
    pub fn is_filter(&self) -> bool {
        matches!(self.ty, Type::Filter)
    }

    /// Returns true if the rule is [`Type::Detection`]
    #[inline]
    pub fn is_detection(&self) -> bool {
        matches!(self.ty, Type::Detection)
    }

    /// Returns `true` if this rule has an include decision.
    pub fn is_include(&self) -> bool {
        self.decision.is_include()
    }

    /// Returns `true` if this rule has an exclude decision.
    pub fn is_exclude(&self) -> bool {
        self.decision.is_exclude()
    }

    /// Returns rule's [`Type`]
    #[inline]
    pub fn ty(&self) -> Type {
        self.ty
    }

    /// Returns `true` if another rule loaded in the same [`Engine`](crate::Engine)
    /// depends on this rule through `rule(name)`.
    ///
    /// This is set when the dependent rule is inserted into the engine, so it is
    /// always `false` for a rule not loaded in an engine. It is independent of the
    /// rule's [`Type`]: a detection rule can also be a dependency.
    #[inline]
    pub(crate) fn is_dep(&self) -> bool {
        self.dep_state_idx.is_some()
    }
}

#[cfg(test)]
mod test {
    use std::borrow::Cow;
    use std::net::IpAddr;

    use super::*;
    use crate::{Event, FieldGetter, FieldNameIterator, FieldValue};
    use gene_derive::{Event, FieldGetter};

    macro_rules! def_event {
            // Match for a struct with fields and field attributes
            ($struct_vis:vis struct $struct_name:ident { $($(#[$field_meta:meta])* $vis:vis $field_name:ident : $field_type:ty),* $(,)? }) => {
                #[derive(Debug, Event, FieldGetter)]
                #[event(id = 42, source = "test".into())]
                $struct_vis struct $struct_name {
                    $(
                        $(#[$field_meta])*
                        $vis $field_name: $field_type
                    ),*
                }
            };
        }

    macro_rules! fake_event {
        ($name:tt, $(($path:literal, $value:expr)),*) => {
            struct $name {}

            impl<'f> FieldGetter<'f> for $name{

                fn get_from_iter(&self, _: FieldNameIterator<'_>) -> Option<$crate::FieldValue<'_>>{
                    None
                }

                fn get_from_path(&self, path: &crate::XPath) -> Option<$crate::FieldValue<'_>> {
                    match path.to_string_lossy().as_ref() {
                        $($path => Some($value.into()),)*
                        _ => None,
                    }
                }
            }

            impl<'e> Event<'e> for $name {

                fn id(&self) -> i64{
                    42
                }

                fn source(&self) -> Cow<'_,str> {
                    "test".into()
                }
            }
        };
    }

    #[test]
    fn test_attack_re() {
        // all the things that should match
        ["T1234", "T1234.456", "TA0043", "S1088", "G1019"]
            .iter()
            .for_each(|s| {
                assert!(ATTACK_ID_RE.is_match(&s.to_uppercase()));
                assert!(ATTACK_ID_RE.is_match(&s.to_lowercase()))
            });

        // all the things that should not match
        ["t1245sTrInG", "t1245-456", "TA_1234", "S 0001"]
            .iter()
            .for_each(|s| assert!(!ATTACK_ID_RE.is_match(s)));
    }

    #[test]
    fn test_serialize_yaml() {
        let r = Rule {
            name: "test".into(),
            ..Default::default()
        };
        let s = serde_yaml::to_string(&r).unwrap();
        let d: Rule = serde_yaml::from_str(&s).unwrap();
        assert_eq!(d.name, "test");
    }

    #[test]
    fn test_rule_match() {
        let test = r#"
---
name: test
matches:
    $a: .data.exe.file == '/bin/ls'
    $b: .data.exe.size > '42'
    $c: .data.exe.size >= '43'
    $d: .data.exe.size < '4242'
    $e: .data.exe.size <= '43'
    $f: .data.exe.perm &= '0x40'
    $g: .data.exe.file ~= '^/bin/ls$'
    $h: .data.exe.file ~= '(?i:/BIN/LS)'
    $i: .data.exe.file == @.data.exe.file
    $k: .data.exe.file == @.data.exe.size
    $l: .data.exe.size == '43'
    $m: .data.exe.size == '0x2b'
condition: $a and $b and $c and $d and $e and $f and $g and $h and $i and not $k and $l and $m
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d)
            .map_err(|e| println!("{e}"))
            .unwrap();

        fake_event!(
            LsEvent,
            (".data.exe.file", "/bin/ls"),
            (".data.exe.size", 43),
            // this should trigger a string convertion to Number
            (".data.exe.perm", "0x10040")
        );

        assert!(cr.match_event(&(LsEvent {}), None).unwrap());
    }

    #[test]
    fn test_incompatible_fields() {
        let test = r#"
---
name: test
matches:
    $b: .data.exe.size > '42'
condition: $b
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        // we need to put something that cannot be transformed to a Number
        fake_event!(Dummy, (".data.exe.size", "42*3"));
        assert!(cr.match_event(&(Dummy {}), None).is_err_and(|e| {
            eprintln!("{e}");
            matches!(e.kind, ErrorKind::Eval(_))
        }));
    }

    #[test]
    fn test_dependency_without_engine() {
        let test = r#"
---
name: test
matches:
    $d: rule(dep)
condition: $d
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        fake_event!(Dummy, (".data.exe.size", "43"));
        assert_eq!(
            cr.match_event(&(Dummy {}), None).unwrap_err().kind,
            ErrorKind::Eval(matcher::Error::DependencyUnresolved("dep".into()))
        );
    }

    #[test]
    fn test_regression_flag_incompatible_field() {
        let test = r#"
---
name: test
matches:
    $f: .data.flags &= 0x4
condition: $f
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        fake_event!(Signed, (".data.flags", -2i64));
        fake_event!(Float, (".data.flags", 4.0f64));
        assert!(matches!(
            cr.match_event(&(Signed {}), None).unwrap_err().kind,
            ErrorKind::Eval(matcher::Error::IncompatibleTypes { .. })
        ));
        assert!(matches!(
            cr.match_event(&(Float {}), None).unwrap_err().kind,
            ErrorKind::Eval(matcher::Error::IncompatibleTypes { .. })
        ));
    }

    #[test]
    fn test_regression_flag_float_value() {
        let test = r#"
---
name: test
matches:
    $f: .data.flags &= 4.0
condition: $f
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        assert!(CompiledRule::try_from(d).is_err());
    }

    #[test]
    fn test_unknown_fields() {
        let test = r#"
---
name: test
matches:
    $b: .data.not_existing_field > '42'
condition: $b
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        fake_event!(Dummy, (".data.exe.size", "43"));
        assert!(cr.match_event(&(Dummy {}), None).is_err_and(|e| {
            eprintln!("{e}");
            matches!(e.kind, ErrorKind::Eval(_))
        }));
    }

    #[test]
    fn test_unknown_operand() {
        let conditions = [
            "$c",
            "$b and $c",
            "$c or $b",
            "not $c",
            "($c)",
            "$b and not $c",
            "$b or ($b and (not ($c)))",
            "all of them and $c",
            "1 of $b or $c",
        ];

        for cond in conditions {
            let test = format!(
                r#"
---
name: test
matches:
    $b: .data.not_existing_field > '42'
condition: {cond}
..."#
            );

            let d: Rule = serde_yaml::from_str(&test).unwrap();
            assert!(
                CompiledRule::try_from(d).is_err_and(|e| matches!(
                    e.kind,
                    ErrorKind::Compile(CompileError::Condition(
                        condition::ParseError::UnknownOperand(ref v)
                    )) if v == "$c"
                )),
                "{cond}"
            );
        }
    }

    #[test]
    fn test_n_of_overflow() {
        let test = r#"
name: test
matches:
    $a: .data.field == 'x'
condition: 99999999999999999999 of them
"#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        assert!(CompiledRule::try_from(d).is_err_and(|e| matches!(
            e.kind,
            ErrorKind::Compile(CompileError::Condition(
                condition::ParseError::InvalidCount(_)
            ))
        )));
    }

    #[test]
    fn test_binder_on_different_arrays() {
        let test = r#"
name: test
matches:
    $a: .file.hashes[i].value == 'x'
    $b: .process.file.hashes[i].algorithm_id == 2
condition: all of them
"#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        assert!(CompiledRule::try_from(d).is_err_and(|e| matches!(
            e.kind,
            ErrorKind::Compile(CompileError::BinderConflict { binder: 'i', ref first, ref second })
                if matches!((first.as_str(), second.as_str()), ("$a", "$b") | ("$b", "$a"))
        )));
    }

    #[test]
    fn test_binders_on_same_or_distinct_arrays() {
        let test = r#"
name: test
matches:
    $a: .file.hashes[i].value == 'x'
    $b: .file.hashes[i].algorithm_id == 2
    $c: .file.hashes[j].value == 'y'
    $d: .observables[k].name == 'z'
condition: all of them
"#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        assert!(CompiledRule::try_from(d).is_ok());
    }

    #[derive(Debug, FieldGetter)]
    struct Hash {
        algorithm_id: u8,
        value: String,
    }

    #[derive(Debug, FieldGetter)]
    struct File {
        hashes: Vec<Hash>,
    }

    def_event!(
        pub struct FileEvent {
            file: File,
        }
    );

    fn file_event(hashes: &[(u8, &str)]) -> FileEvent {
        let hashes = hashes
            .iter()
            .map(|(algorithm_id, value)| Hash {
                algorithm_id: *algorithm_id,
                value: value.to_string(),
            })
            .collect();
        FileEvent {
            file: File { hashes },
        }
    }

    fn compile_rule(yaml: &str) -> CompiledRule {
        let d: Rule = serde_yaml::from_str(yaml).unwrap();
        CompiledRule::try_from(d).unwrap()
    }

    #[test]
    fn test_binder_matches_on_same_element() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
    $b: .file.hashes[i].value == 'x'
condition: $a and $b
"#,
        );

        // matching across elements would: one element has algorithm 2, another has value 'x'
        let event = file_event(&[(1, "x"), (2, "y")]);
        assert_eq!(cr.match_event(&event, None), Ok(false));

        let event = file_event(&[(1, "y"), (2, "x")]);
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_distinct_binders_match_different_elements() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
    $b: .file.hashes[j].value == 'x'
condition: $a and $b
"#,
        );

        let event = file_event(&[(1, "x"), (2, "y")]);
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_binder_negation_applies_to_bound_element() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
    $b: .file.hashes[i].value == 'y'
condition: $a and not $b
"#,
        );

        let event = file_event(&[(1, "x"), (2, "y")]);
        assert_eq!(cr.match_event(&event, None), Ok(false));

        let event = file_event(&[(1, "y"), (2, "x")]);
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_binder_mixed_with_plain_operand() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
    $b: .file.hashes[i].value == 'x'
    $c: .file.hashes is some
condition: all of them
"#,
        );

        let event = file_event(&[(2, "x"), (1, "z")]);
        assert_eq!(cr.match_event(&event, None), Ok(true));

        let event = file_event(&[(2, "y"), (1, "x")]);
        assert_eq!(cr.match_event(&event, None), Ok(false));
    }

    /// Serves `.name` only through an overridden `get_from_path`.
    #[derive(Debug, Event)]
    #[event(id = 42, source = "test".into())]
    struct CustomPathEvent {
        file: File,
    }

    impl<'f> FieldGetter<'f> for CustomPathEvent {
        fn get_from_path(&'f self, path: &crate::XPath) -> Option<FieldValue<'f>> {
            if path.to_string_lossy() == ".name" {
                return Some("custom".into());
            }
            self.get_from_iter(FieldNameIterator::from(path))
        }

        fn get_from_iter(&'f self, mut i: FieldNameIterator<'_>) -> Option<FieldValue<'f>> {
            if i.next_field_name()? != "file" {
                return None;
            }
            self.file.get_from_iter(i)
        }
    }

    #[test]
    fn test_binder_keeps_custom_get_from_path_for_plain_operand() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
    $b: .name == 'custom'
condition: $a and $b
"#,
        );

        let event = CustomPathEvent {
            file: File {
                hashes: vec![Hash {
                    algorithm_id: 2,
                    value: "x".into(),
                }],
            },
        };
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_binder_on_empty_array_does_not_match() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].value == 'x'
condition: $a
"#,
        );

        let event = file_event(&[]);
        assert_eq!(cr.match_event(&event, None), Ok(false));
    }

    #[test]
    fn test_binder_negation_on_empty_array_matches() {
        // no element can equal 'x', so the negation holds
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].value == 'x'
condition: not $a
"#,
        );

        let event = file_event(&[]);
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_binder_negation_matches_if_some_element_differs() {
        // the condition is evaluated per element, so `not $a` means
        // "some element is not 'x'", not "no element is 'x'"
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].value == 'x'
condition: not $a
"#,
        );

        let event = file_event(&[(1, "x"), (1, "y")]);
        assert_eq!(cr.match_event(&event, None), Ok(true));

        let event = file_event(&[(1, "x")]);
        assert_eq!(cr.match_event(&event, None), Ok(false));
    }

    #[test]
    fn test_binder_on_empty_array_keeps_plain_operand() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $name: .name == 'custom'
    $h: .file.hashes[i].algorithm_id == 2
    $v: .file.hashes[i].value == 'x'
condition: $name or ($h and $v)
"#,
        );

        let event = CustomPathEvent {
            file: File { hashes: vec![] },
        };
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_path_through_unbound_array_is_error() {
        let matches = [
            ".file.hashes.value is some",
            ".file.hashes.value is none",
            ".file.hashes.value == 'x'",
            ".file.hashes.unknown == 'x'",
        ];
        // the rule is wrong whatever the array holds
        let events = [file_event(&[]), file_event(&[(1, "x")])];

        for m in matches {
            let cr = compile_rule(&format!(
                "name: test\nmatches:\n    $a: {m}\ncondition: $a\n"
            ));
            for event in &events {
                assert_eq!(
                    cr.match_event(event, None).map_err(|e| e.kind),
                    Err(ErrorKind::Eval(matcher::Error::UnboundArray(
                        ".file.hashes".into()
                    ))),
                    "{m} on {event:?}"
                );
            }
        }
    }

    #[test]
    fn test_empty_vector_field_is_some() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $some: .file.hashes is some
    $none: .file.hashes is none
condition: $some and not $none
"#,
        );

        let event = file_event(&[]);
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    def_event!(
        pub struct ParentFileEvent {
            file: File,
            parent: File,
        }
    );

    #[test]
    fn test_binder_on_empty_array_keeps_other_binder() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $f: .file.hashes[i].value == 'y'
    $p: .parent.hashes[j].value == 'x'
condition: $f or $p
"#,
        );

        // the matching element comes last, so every element of the other array
        // must be visited while one array is empty, whatever the odometer order
        let event = ParentFileEvent {
            file: file_event(&[]).file,
            parent: file_event(&[(1, "z"), (1, "x")]).file,
        };
        assert_eq!(cr.match_event(&event, None), Ok(true));

        let event = ParentFileEvent {
            file: file_event(&[(1, "z"), (1, "y")]).file,
            parent: file_event(&[]).file,
        };
        assert_eq!(cr.match_event(&event, None), Ok(true));

        let event = ParentFileEvent {
            file: file_event(&[]).file,
            parent: file_event(&[(1, "z")]).file,
        };
        assert_eq!(cr.match_event(&event, None), Ok(false));
    }

    #[test]
    fn test_field_comparison_through_unbound_array_is_error() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes.value == @.parent.hashes.value
condition: $a
"#,
        );

        let event = ParentFileEvent {
            file: file_event(&[(1, "x")]).file,
            parent: file_event(&[(1, "x")]).file,
        };
        assert_eq!(
            cr.match_event(&event, None).map_err(|e| e.kind),
            Err(ErrorKind::Eval(matcher::Error::UnboundArray(
                ".file.hashes".into()
            )))
        );
    }

    #[test]
    fn test_binder_on_missing_array() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.missing[i].value == 'x'
condition: $a
"#,
        );

        let event = file_event(&[(1, "x")]);
        assert_eq!(
            cr.match_event(&event, None).map_err(|e| e.kind),
            Err(ErrorKind::Eval(matcher::Error::FieldNotFound(
                ".file.missing".into()
            )))
        );
    }

    #[test]
    fn test_binder_on_array_below_missing_field() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .missing.hashes[i].value == 'x'
condition: $a
"#,
        );

        let event = file_event(&[(1, "x")]);
        assert_eq!(
            cr.match_event(&event, None).map_err(|e| e.kind),
            Err(ErrorKind::Eval(matcher::Error::FieldNotFound(
                ".missing.hashes".into()
            )))
        );
    }

    def_event!(
        pub struct OptionalFileEvent {
            file: Option<File>,
            hashes: Option<Vec<Hash>>,
        }
    );

    #[test]
    fn test_binder_below_none_option_does_not_match() {
        // like a plain path, a path below a `None` option cannot be checked
        let event = OptionalFileEvent {
            file: None,
            hashes: None,
        };
        for path in [".file.hashes[i].value", ".hashes[i].value"] {
            for (condition, expected) in [("$a", false), ("not $a", true)] {
                let cr = compile_rule(&format!(
                    r#"
name: test
matches:
    $a: {path} == 'x'
condition: {condition}
"#
                ));
                assert_eq!(
                    cr.match_event(&event, None),
                    Ok(expected),
                    "{path}: {condition}"
                );
            }
        }
    }

    #[test]
    fn test_binder_on_non_array() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file[i].hashes.value == 'x'
condition: $a
"#,
        );

        let event = file_event(&[(1, "x")]);
        assert_eq!(
            cr.match_event(&event, None).map_err(|e| e.kind),
            Err(ErrorKind::Eval(matcher::Error::IncompatibleTypes {
                path: ".file".into(),
                expect: "vector",
                got: "some",
            }))
        );
    }

    #[derive(Debug, FieldGetter)]
    struct Proc {
        hashes: Vec<Hash>,
    }

    def_event!(
        pub struct ProcsEvent {
            procs: Vec<Proc>,
        }
    );

    #[test]
    fn test_binder_behind_unbound_array() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .procs.hashes[i].value == 'x'
condition: $a
"#,
        );

        let procs = ProcsEvent {
            procs: vec![
                Proc {
                    hashes: file_event(&[(1, "x"), (1, "y")]).file.hashes,
                },
                Proc {
                    hashes: file_event(&[(1, "z")]).file.hashes,
                },
            ],
        };
        // the rule is wrong whatever the outer array holds
        let no_procs = ProcsEvent { procs: vec![] };
        for event in [&procs, &no_procs] {
            assert_eq!(
                cr.match_event(event, None).map_err(|e| e.kind),
                Err(ErrorKind::Eval(matcher::Error::UnboundArray(
                    ".procs".into()
                ))),
                "{event:?}"
            );
        }
    }

    #[derive(Debug, FieldGetter)]
    struct Privilege {
        name: String,
    }

    #[derive(Debug, FieldGetter)]
    struct Group {
        name: String,
        privileges: Vec<Privilege>,
    }

    def_event!(
        pub struct GroupsEvent {
            groups: Vec<Group>,
        }
    );

    fn groups_event(privileges: &[&str]) -> GroupsEvent {
        let privileges = privileges
            .iter()
            .map(|name| Privilege {
                name: name.to_string(),
            })
            .collect();
        GroupsEvent {
            groups: vec![Group {
                name: "admins".into(),
                privileges,
            }],
        }
    }

    fn assert_unbound_array(m: &str, events: &[&GroupsEvent], array: &str) {
        let cr = compile_rule(&format!(
            r#"
name: test
matches:
    $a: {m}
condition: $a
"#
        ));
        for event in events {
            assert_eq!(
                cr.match_event(*event, None).map_err(|e| e.kind),
                Err(ErrorKind::Eval(matcher::Error::UnboundArray(array.into()))),
                "{m} on {event:?}"
            );
        }
    }

    #[test]
    fn test_unbound_array_after_binder() {
        // the rule is wrong whatever the unbound array holds
        let events = [&groups_event(&["x"]), &groups_event(&[])];
        for m in [
            ".groups[i].privileges.name is some",
            ".groups[i].privileges.name == 'x'",
        ] {
            assert_unbound_array(m, &events, ".groups[i].privileges");
        }
    }

    #[test]
    fn test_binder_on_field_projected_through_unbound_array() {
        let events = [&groups_event(&[]), &GroupsEvent { groups: vec![] }];
        for m in [".groups.name[i] is some", ".groups.name[i] == 'admins'"] {
            assert_unbound_array(m, &events, ".groups");
        }
    }

    def_event!(
        pub struct MatrixEvent {
            matrix: Vec<Vec<String>>,
        }
    );

    #[test]
    fn test_binder_on_vector_of_vectors() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .matrix[i] is some
condition: $a
"#,
        );

        let event = MatrixEvent {
            matrix: vec![vec!["x".into()], vec![]],
        };
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_vector_of_vectors_field_is_some() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .matrix is some
condition: $a
"#,
        );

        let event = MatrixEvent {
            matrix: vec![vec!["x".into()]],
        };
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[derive(Debug, FieldGetter)]
    struct MapFile {
        hashes: Vec<HashMap<String, String>>,
    }

    def_event!(
        pub struct MapFileEvent {
            file: MapFile,
        }
    );

    fn map_file_event(hashes: &[&[(&str, &str)]]) -> MapFileEvent {
        let hashes = hashes
            .iter()
            .map(|fields| {
                fields
                    .iter()
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect()
            })
            .collect();
        MapFileEvent {
            file: MapFile { hashes },
        }
    }

    #[test]
    fn test_binder_skips_element_missing_field() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
    $b: .file.hashes[i].value == 'y'
condition: $a and $b
"#,
        );

        let event = map_file_event(&[&[("value", "x")], &[("algorithm_id", "2"), ("value", "y")]]);
        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_binder_field_missing_in_every_element() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
condition: $a
"#,
        );

        let event = map_file_event(&[&[("value", "x")], &[("value", "y")]]);
        assert_eq!(
            cr.match_event(&event, None).map_err(|e| e.kind),
            Err(ErrorKind::Eval(matcher::Error::FieldNotFound(
                ".file.hashes[i].algorithm_id".into()
            )))
        );
    }

    #[test]
    fn test_binder_keeps_field_not_found_on_plain_operand() {
        let cr = compile_rule(
            r#"
name: test
matches:
    $a: .file.hashes[i].algorithm_id == 2
    $b: .unknown == 'x'
condition: $a and $b
"#,
        );

        // `$b` is only evaluated on the second element, where `$a` is true
        let event = file_event(&[(1, "x"), (2, "y")]);
        assert_eq!(
            cr.match_event(&event, None).map_err(|e| e.kind),
            Err(ErrorKind::Eval(matcher::Error::FieldNotFound(
                ".unknown".into()
            )))
        );
    }

    #[test]
    fn test_match_all_rule_operand() {
        let test = r#"
---
name: test
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        fake_event!(Dummy, (".data.exe.size", "43"));

        assert!(cr.match_event(&(Dummy {}), None).unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn test_raw_path_matching() {
        use crate::RawPath;
        use std::path::PathBuf;
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        // rules see invalid UTF-8 bytes as `\xNN`, the way they are serialized
        let test = r#"
---
name: test
match-on:
    events:
        test: [42]
matches:
    $a: .path == '/some/\xff'
    $b: .path ~= '\\xff$'
condition: $a and $b
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                path: RawPath<'static>,
            }
        );

        let path = PathBuf::from(OsString::from_vec(b"/some/\xff".to_vec()));
        assert!(cr
            .match_event(&(Dummy { path: path.into() }), None)
            .unwrap());
    }

    #[test]
    fn test_ip_addr_matching() {
        let test = r#"
---
name: test
match-on:
    events:
        test: [42]
matches:
    $a: .ip == "8.8.4.4"
    #starts with 8.8
    $b: .ip ~= "^8\.8\."
condition: $a and $b
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                ip: IpAddr,
            }
        );

        assert!(cr
            .match_event(
                &(Dummy {
                    ip: "8.8.4.4".parse().unwrap(),
                }),
                None
            )
            .unwrap());
    }

    #[test]
    fn test_templates() {
        let test = r#"
---
name: test
matches:
    $a: '{{path}} == "{{pattern}}"'
    $b: .ip ~= "^8\.8\."
condition: $a and $b
..."#;

        let mut templates = HashMap::new();
        templates.insert("path".to_string(), ".data.file.exe".to_string());
        templates.insert("pattern".into(), "8.8.4.4".into());

        let d = serde_yaml::from_str::<'_, Rule>(test)
            .unwrap()
            .apply_templates(&templates.into());

        let matches = d.matches.unwrap();
        let m = matches.get("$a").unwrap();
        assert_eq!(m, r#".data.file.exe == "8.8.4.4""#);
    }

    #[test]
    fn test_all_of_them() {
        let test = r#"
---
name: test
matches:
    $a: .ip == "8.8.4.4"
    $b: .ip ~= "^8\.8\."
condition: all of them
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                ip: IpAddr,
            }
        );

        let event = Dummy {
            ip: "8.8.4.4".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_all_of_vars() {
        let test = r#"
---
name: test
matches:
    $ip1: .ip == "8.8.4.4"
    $ip2: .ip ~= "^8\.8\."
    $t : .ip == "4.4.4.4"
condition: all of $ip
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                ip: IpAddr,
            }
        );

        let event = Dummy {
            ip: "8.8.4.4".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_any_of_them() {
        let test = r#"
---
name: test
matches:
    $a: .ip == "8.8.4.4"
    $b: .ip ~= "^8\.8\."
condition: any of them
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                ip: IpAddr,
            }
        );

        let event = Dummy {
            ip: "8.8.42.42".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_any_of_vars() {
        let test = r#"
---
name: test
matches:
    $ip2: .ip == "42.42.42.42"
    $ip3: .ip == "8.8.4.4"
condition: any of $ip
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                ip: IpAddr,
            }
        );

        for (ip, expect) in [
            ("42.42.42.42", true),
            ("8.8.4.4", true),
            ("255.0.0.0", false),
        ] {
            let event = Dummy {
                ip: ip.parse().unwrap(),
            };

            assert_eq!(cr.match_event(&event, None), Ok(expect));
        }
    }

    #[test]
    fn test_n_of_them() {
        let test = r#"
---
name: test
matches:
    $path1: .path == "/bin/ls"
    $ip2: .ip == "42.42.42.42"
    $ip3: .ip == "8.8.4.4"
condition: 2 of them
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                path: String,
                ip: IpAddr,
            }
        );

        let event = Dummy {
            path: "/bin/ls".into(),
            ip: "42.42.42.42".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_n_of_vars() {
        let test = r#"
---
name: test
matches:
    $path1: .path == "/bin/ls"
    $path2: .path == "/bin/true"
    $ip1: .ip == "42.42.42.42"
    $ip2: .ip == "8.8.4.4"
condition: 1 of $path or 1 of $ip
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                path: String,
                ip: IpAddr,
            }
        );

        let event = Dummy {
            path: "/bin/ls".into(),
            ip: "42.42.42.42".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));

        let event = Dummy {
            path: "/bin/true".into(),
            ip: "8.8.4.4".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_none_of_them() {
        let test = r#"
---
name: test
matches:
    $a: .ip == "8.8.4.4"
    $b: .ip ~= "^8\.8\."
condition: none of them
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                ip: IpAddr,
            }
        );

        let event = Dummy {
            ip: "42.42.42.42".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_none_of_vars() {
        let test = r#"
---
name: test
matches:
    $ip1: .ip == "8.8.4.4"
    $ip2: .ip ~= "^8\.8\."
condition: none of $ip
..."#;

        let d: Rule = serde_yaml::from_str(test).unwrap();
        let cr = CompiledRule::try_from(d).unwrap();

        def_event!(
            pub struct Dummy {
                ip: IpAddr,
            }
        );

        let event = Dummy {
            ip: "42.42.42.42".parse().unwrap(),
        };

        assert_eq!(cr.match_event(&event, None), Ok(true));
    }

    #[test]
    fn test_deserialization_error() {
        let test = r#"
---
name: test
matches:
    $ip: .ip == "8.8.4.4"
    $ip: .ip ~= "^8\.8\."
condition: none of $ip
..."#;

        assert!(serde_yaml::from_str::<Rule>(test).is_err());
    }
}
