use core::hash::Hash;
use std::{borrow::Cow, str::FromStr};

use thiserror::Error;

use crate::rules::matcher::{MatchParser, Rule};

#[derive(Error, Debug, Clone, PartialEq)]
pub enum PathError {
    #[error("{0}")]
    Parse(#[from] Box<pest::error::Error<Rule>>),
}

/// A segment of an [`XPath`].
///
/// `.file.hashes[i].value` is made of `Name("file")`, `Name("hashes")`,
/// `Binder('i')` and `Name("value")`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    /// A field name.
    Name(String),
    /// A binder (`[x]`) naming one element of the array it follows.
    /// Holds the binder's lowercase ASCII letter.
    Binder(char),
}

impl Segment {
    #[inline]
    pub(crate) fn is_binder(&self) -> bool {
        matches!(self, Self::Binder(_))
    }
}

/// Cross Path allowing to recursively retrieve a [FieldValue](crate::FieldValue)
/// from a structure implementing [`FieldGetter`](crate::FieldGetter).
///
/// # Example:
///
/// ```rust
/// use ::gene_derive::FieldGetter;
/// use ::gene::{XPath, FieldGetter, FieldValue, FieldNameIterator};
///
/// #[derive(FieldGetter)]
/// struct LogData
/// {
///     a: String,
///     b: i32,
///     c: f64,
/// }
///
/// #[derive(FieldGetter)]
/// struct LogEntry
/// {
///     name: String,
///     data: LogData,
/// }
///
/// let e = LogEntry{
///     name: "SomeEntry".into(),
///     data: LogData{
///         a: "SomeData".into(),
///         b: 42,
///         c: 24.0,
///     }
/// };
///
/// let p = XPath::parse(".name").unwrap();
/// assert_eq!(e.get_from_path(&p), Some("SomeEntry".into()));
///
/// let p = XPath::parse(".data.a").unwrap();
/// assert_eq!(e.get_from_path(&p), Some("SomeData".into()));
///
/// let p = XPath::parse(".data.b").unwrap();
/// assert_eq!(e.get_from_path(&p), Some(42.into()));
///
/// let p = XPath::parse(".data.c").unwrap();
/// assert_eq!(e.get_from_path(&p), Some(24.0.into()));
/// ```
#[derive(Clone, Debug, Eq)]
pub struct XPath {
    path: String,
    segments: Vec<Segment>,
}

impl Hash for XPath {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.path.hash(state)
    }
}

impl FromStr for XPath {
    type Err = PathError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl PartialEq for XPath {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        if self.path.len() != other.path.len() {
            return false;
        }

        let mut o = other.path.as_bytes().iter().rev();
        for b in self.path.as_bytes().iter().rev() {
            if Some(b) != o.next() {
                return false;
            }
        }
        true
    }
}

impl std::fmt::Display for XPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.path)
    }
}

impl XPath {
    /// Parses a string into an `XPath`.
    ///
    /// Creates an `XPath` from a string representation, validating the path structure
    /// and extracting segments. The path string should use dot notation (e.g., `.field.subfield`)
    /// to represent nested field access.
    ///
    /// # Errors
    ///
    /// Returns `PathError` if the path string is malformed or contains invalid characters.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use gene::XPath;
    ///
    /// let path = XPath::parse(".field.subfield").unwrap();
    /// assert_eq!(path.to_string_lossy(), ".field.subfield");
    /// ```
    #[inline]
    pub fn parse<S: AsRef<str>>(s: S) -> Result<Self, PathError> {
        Ok(XPath {
            path: String::from(s.as_ref()),
            segments: MatchParser::parse_path(s)?,
        })
    }

    /// Returns a reference to the segments of this path.
    ///
    /// Path segments are the individual components extracted from the path string.
    /// For a path like `.a.b[i].c`, the segments will be
    /// `[Name("a"), Name("b"), Binder('i'), Name("c")]`.
    /// The dot (`.`) character is used as the segment separator.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use gene::{Segment, XPath};
    ///
    /// let path = XPath::parse(".field.subfield").unwrap();
    /// let segments = path.segments();
    /// assert_eq!(
    ///     segments,
    ///     &[Segment::Name("field".into()), Segment::Name("subfield".into())]
    /// );
    /// ```
    #[inline]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Returns an iterator over the segments of this path.
    ///
    /// This provides a more efficient way to access path segments when you need
    /// to iterate over them rather than access the full vector. The iterator
    /// yields references to each [`Segment`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use gene::{Segment, XPath};
    ///
    /// let path = XPath::parse(".field.subfield").unwrap();
    /// let mut iter = path.iter_segments();
    /// assert_eq!(iter.next(), Some(&Segment::Name("field".into())));
    /// assert_eq!(iter.next(), Some(&Segment::Name("subfield".into())));
    /// assert_eq!(iter.next(), None);
    /// ```
    #[inline]
    pub fn iter_segments(&self) -> core::slice::Iter<'_, Segment> {
        self.segments.iter()
    }

    pub(crate) fn binder_count(&self) -> usize {
        self.iter_segments()
            .filter(|segment| segment.is_binder())
            .count()
    }

    /// Returns a borrowed string representation of this path.
    ///
    /// This method provides efficient access to the original path string
    /// without allocation. The returned `Cow` will typically be a borrowed
    /// reference to the internal string data.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use gene::XPath;
    ///
    /// let path = XPath::parse(".field.subfield").unwrap();
    /// assert_eq!(path.to_string_lossy(), ".field.subfield");
    /// ```
    #[inline]
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        Cow::from(&self.path)
    }
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use super::{Segment, XPath};

    fn name(s: &str) -> Segment {
        Segment::Name(s.into())
    }

    #[test]
    fn test_path() {
        let s = r#".data.exe.file."with space"."with .""#;
        let p = XPath::from_str(s).unwrap();
        assert_eq!(p.to_string_lossy(), s);
        assert_eq!(p.segments[0], name("data"));
        assert_eq!(p.segments[1], name("exe"));
        assert_eq!(p.segments[2], name("file"));
        assert_eq!(p.segments[3], name("with space"));
        assert_eq!(p.segments[4], name("with ."));
        assert_eq!(p, XPath::from_str(s).unwrap());

        let mut i = p.iter_segments();
        assert_eq!(i.next(), Some(&name("data")));
        assert_eq!(i.next(), Some(&name("exe")));
        assert_eq!(i.next(), Some(&name("file")));
        assert_eq!(i.next(), Some(&name("with space")));
        assert_eq!(i.next(), Some(&name("with .")));
    }

    #[test]
    fn test_path_with_binders() {
        let s = r#".file.hashes[i].value."with space"[j]"#;
        let p = XPath::from_str(s).unwrap();
        assert_eq!(p.to_string(), s);
        assert_eq!(
            p.segments(),
            &[
                name("file"),
                name("hashes"),
                Segment::Binder('i'),
                name("value"),
                name("with space"),
                Segment::Binder('j'),
            ]
        );
    }

    #[test]
    fn test_path_rejects_leading_binder() {
        assert!(XPath::from_str("[i].file").is_err());
    }

    #[test]
    fn test_path_rejects_trailing_garbage() {
        for invalid in [".a.b[I]", ".a.b[0]", ".a.b!", ".a.b[i]x"] {
            assert!(XPath::from_str(invalid).is_err(), "{invalid}");
        }
        assert!(XPath::from_str(".a.b[i].c").is_ok());
    }
}
