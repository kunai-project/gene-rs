use std::{borrow::Cow, collections::HashMap, net::IpAddr, rc::Rc, sync::Arc};

use crate::{FieldValue, Segment, XPath};

/// An iterator over field names in an [`XPath`]-like path.
///
/// This iterator is used to traverse field names in structured data paths,
/// such as `.parent.child.field` in jq notation. It provides methods to
/// access the current field name and advance to the next one.
///
/// The iterator can be created from an [`XPath`] using the [`From`] trait,
/// or directly from a slice of [`Segment`]s. Binder segments (`[x]`) are
/// skipped: only field names are returned.
///
/// # Examples
///
/// ```
/// use gene::{FieldNameIterator, Segment, XPath};
///
/// // From XPath
/// let path = XPath::parse(".parent.children[c].field").unwrap();
/// let mut iter = FieldNameIterator::from(&path);
///
/// assert_eq!(iter.next_field_name(), Some("parent"));
/// assert_eq!(iter.next_field_name(), Some("children"));
/// assert_eq!(iter.next_field_name(), Some("field"));
/// assert_eq!(iter.next_field_name(), None);
///
/// // From segments directly
/// let segments = vec![Segment::Name("parent".into()), Segment::Name("field".into())];
/// let mut iter = FieldNameIterator::from(segments.as_slice());
///
/// assert_eq!(iter.next_field_name(), Some("parent"));
/// assert_eq!(iter.next_field_name(), Some("field"));
/// assert_eq!(iter.next_field_name(), None);
/// ```
#[derive(Clone)]
pub struct FieldNameIterator<'f> {
    i: Option<usize>,
    segments: &'f [Segment],
    bindings: &'f [Binding],
}

/// A binder name (`b'i'` for `[i]`) and the index of the array element it is bound to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Binding {
    pub(crate) name: u8,
    pub(crate) index: usize,
    /// Length of the bound array, only used by rules to visit every element.
    pub(crate) length: usize,
}

impl Binding {
    pub(crate) fn new(name: u8, index: usize, length: usize) -> Self {
        Self {
            name,
            index,
            length,
        }
    }
}

impl<'f> From<&'f [Segment]> for FieldNameIterator<'f> {
    fn from(value: &'f [Segment]) -> Self {
        Self::with_bindings(value, &[])
    }
}

impl<'f> From<&'f XPath> for FieldNameIterator<'f> {
    fn from(value: &'f XPath) -> Self {
        value.segments().into()
    }
}

impl<'f> FieldNameIterator<'f> {
    pub(crate) fn with_bindings(segments: &'f [Segment], bindings: &'f [Binding]) -> Self {
        Self {
            i: None,
            segments,
            bindings,
        }
    }

    #[inline]
    fn next_index(&self) -> Option<usize> {
        match self.i {
            Some(i) => i.checked_add(1),
            None => Some(0),
        }
    }

    /// Moves past the binder following the current field, if any, and
    /// returns the element index it is bound to.
    // The binder is consumed so that a nested `Vec` does not see it again.
    #[inline]
    fn next_bound_index(&mut self) -> Option<usize> {
        let next = self.next_index()?;
        let Some(Segment::Binder(binder)) = self.segments.get(next) else {
            return None;
        };
        self.i = Some(next);
        self.bindings
            .iter()
            .find(|binding| binding.name == *binder)
            .map(|binding| binding.index)
    }

    /// Advances the iterator and returns the next field name.
    ///
    /// This method moves the iterator to the next field name and returns it,
    /// skipping binder segments. On the first call, it returns the first field name.
    /// When the iterator reaches the end, it returns `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// use gene::{FieldNameIterator, XPath};
    ///
    /// let path = XPath::parse(".field1[i].field2").unwrap();
    /// let mut iter = FieldNameIterator::from(&path);
    ///
    /// assert_eq!(iter.next_field_name(), Some("field1"));
    /// assert_eq!(iter.next_field_name(), Some("field2"));
    /// assert_eq!(iter.next_field_name(), None);
    /// ```
    #[inline]
    pub fn next_field_name(&mut self) -> Option<&str> {
        loop {
            let next = self.next_index()?;
            self.i = Some(next);
            match self.segments.get(next)? {
                Segment::Name(name) => return Some(name),
                Segment::Binder(_) => continue,
            }
        }
    }

    /// Checks if the iterator is at the last field name.
    ///
    /// Returns `true` if no field name follows the current position (trailing
    /// binders are ignored), indicating that this is a terminal field access.
    /// Returns `false` otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use gene::{FieldNameIterator, XPath};
    ///
    /// let path = XPath::parse(".field1.field2[i]").unwrap();
    /// let mut iter = FieldNameIterator::from(&path);
    ///
    /// assert_eq!(iter.next_field_name(), Some("field1"));
    /// assert!(!iter.is_terminal()); // At start, not terminal
    /// assert_eq!(iter.next_field_name(), Some("field2"));
    /// assert!(iter.is_terminal()); // After advancing once, at last field
    /// ```
    #[inline]
    pub fn is_terminal(&self) -> bool {
        let next = self.i.unwrap_or_default() + 1;
        // past the end is not terminal, same as for an empty path
        self.segments
            .get(next..)
            .is_some_and(|rest| rest.iter().all(|s| matches!(s, Segment::Binder(_))))
    }
}

/// Trait representing a log event that can be scanned by the engine.
///
/// Events provide access to their unique identifier, source, and field values
/// through the [`FieldGetter`] trait. This trait is typically derived using
/// the [`Event`] derive macro from `gene_derive`.
///
/// # Examples
///
/// ```
/// use gene::{FieldValue, Event, FieldGetter, FieldNameIterator};
/// use gene_derive::{Event, FieldGetter};
/// use std::borrow::Cow;
///
/// // Simple event with derive macro
/// #[derive(Event, FieldGetter)]
/// #[event(id = 42, source = "syslog".into())]
/// struct SyslogEvent {
///     message: String,
///     severity: u8,
/// }
/// ```
pub trait Event<'event>: FieldGetter<'event> {
    /// Returns the unique identifier for this event.
    ///
    /// The ID is used by rules to determine which events they apply to
    /// through the `match-on` directive.
    fn id(&self) -> i64;

    /// Returns the source of this event.
    ///
    /// The source is used by rules to determine which events they apply to
    /// through the `match-on` directive.
    fn source(&self) -> Cow<'_, str>;
}

/// Trait for fetching field values from structured data using XPath-like paths.
///
/// Implementors of this trait provide access to their fields through two methods:
/// - `get_from_path`: The primary interface using [`XPath`] expressions
/// - `get_from_iter`: A lower-level interface using path segment iterators
///
/// This trait is typically implemented automatically via the [`FieldGetter`] derive macro,
/// but can be implemented manually for custom data structures.
///
/// # Examples
///
/// ```
/// use gene::{FieldGetter, FieldValue, FieldNameIterator};
/// use std::net::IpAddr;
///
/// struct NetworkEvent {
///     source_ip: IpAddr,
///     destination_ip: IpAddr,
///     port: u16,
/// }
///
/// impl<'f> FieldGetter<'f> for NetworkEvent {
///     fn get_from_iter(
///         &'f self,
///         mut i: FieldNameIterator,
///     ) -> Option<FieldValue<'f>> {
///         match i.next_field_name() {
///             Some("source_ip") => Some(self.source_ip.to_string().into()),
///             Some("destination_ip") => Some(self.destination_ip.to_string().into()),
///             Some("port") => Some(self.port.into()),
///             _ => None,
///         }
///     }
/// }
/// ```
///
/// # Field Value Types
///
/// The trait returns [`FieldValue`] enum which can represent:
/// - Primitive types (numbers, booleans, strings)
/// - Complex types (IP addresses, paths, etc.)
/// - Collections (vectors, hash maps)
/// - Optional/nested values
///
/// Rules use these field values for pattern matching and condition evaluation.
pub trait FieldGetter<'field> {
    /// Gets a field value using an [`XPath`] expression.
    ///
    /// This is the primary method for field access and is called by the engine
    /// when evaluating rule conditions. The default implementation delegates
    /// to `get_from_iter` for convenience.
    ///
    /// # Arguments
    ///
    /// * `path` - The XPath expression identifying the field to retrieve
    ///
    /// # Returns
    ///
    /// * `Some(FieldValue)` if the field exists and can be accessed
    /// * `None` if the field does not exist or cannot be accessed
    ///
    /// # Notes
    ///
    /// Most implementations should rely on the default implementation and
    /// override [`Self::get_from_iter`] instead of overriding this method.
    #[inline]
    fn get_from_path(&'field self, path: &XPath) -> Option<FieldValue<'field>> {
        self.get_from_iter(FieldNameIterator::from(path))
    }

    /// Gets a field value using an iterator of path segments.
    ///
    /// This lower-level method provides direct access to path segments for
    /// implementors who need more control over path processing. It's called
    /// by the default implementation of `get_from_path`.
    ///
    /// # Arguments
    ///
    /// * `i` - An iterator over the path segments
    ///
    /// # Returns
    ///
    /// * `Some(FieldValue)` if the field exists and can be accessed
    /// * `None` if the field does not exist or cannot be accessed
    fn get_from_iter(&'field self, i: FieldNameIterator<'_>) -> Option<FieldValue<'field>>;
}

macro_rules! impl_with_getter {
    ($(($type:ty, $getter:tt)),*) => {
        $(
            impl<'f> FieldGetter<'f> for $type {
                #[inline]
                fn get_from_iter(&'f self, i: FieldNameIterator<'_>) -> Option<FieldValue<'f>> {
                    if !i.is_terminal() {
                        return None;
                    }
                    Some(self.$getter().into())
                }
            }
        )*
    };
}

macro_rules! impl_for_type {
    ($($type: ty),*) => {
        $(
            impl<'f> FieldGetter<'f>  for $type {
                #[inline]
                fn get_from_iter(&'f self, i: FieldNameIterator<'_>) -> Option<FieldValue<'f>> {
                    if !i.is_terminal() {
                        return None;
                    }
                    Some(self.into())
                }
            }
        )*
    };
}

impl_for_type!(
    Cow<'_, str>,
    &'_ str,
    str,
    String,
    i8,
    i16,
    i32,
    i64,
    isize,
    u8,
    u16,
    u32,
    u64,
    usize,
    f32,
    f64,
    bool
);

impl_with_getter!((IpAddr, to_string));

#[cfg(feature = "uuid")]
impl_with_getter!((uuid::Uuid, to_string));

impl<'field, T> FieldGetter<'field> for Option<T>
where
    T: FieldGetter<'field>,
{
    #[inline]
    fn get_from_iter(&'field self, i: FieldNameIterator<'_>) -> Option<FieldValue<'field>> {
        match self {
            Some(v) => v.get_from_iter(i),
            None => Some(FieldValue::None),
        }
    }
}

macro_rules! impl_for_smart_pointer {
    ($($ptr:ident),*) => {
        $(
            impl<'field, T> FieldGetter<'field> for $ptr<T>
            where
                T: FieldGetter<'field> + ?Sized,
            {
                #[inline]
                fn get_from_iter(&'field self, i: FieldNameIterator<'_>) -> Option<FieldValue<'field>> {
                    (**self).get_from_iter(i)
                }
            }
        )*
    };
}

impl_for_smart_pointer!(Arc, Rc, Box);

impl<'f, T> FieldGetter<'f> for HashMap<String, T>
where
    T: FieldGetter<'f>,
{
    #[inline]
    fn get_from_iter(&'f self, mut i: FieldNameIterator<'_>) -> Option<FieldValue<'f>> {
        let k = match i.next_field_name() {
            Some(s) => s,
            None => {
                // No key to look up, return Some to indicate map existence
                return Some(FieldValue::Some);
            }
        };

        self.get(k)?.get_from_iter(i)
    }
}

impl<'f, T> FieldGetter<'f> for Vec<T>
where
    T: FieldGetter<'f>,
{
    #[inline]
    fn get_from_iter(&'f self, mut i: FieldNameIterator<'_>) -> Option<FieldValue<'f>> {
        if let Some(index) = i.next_bound_index() {
            return self.get(index)?.get_from_iter(i);
        }

        let values: Vec<FieldValue<'f>> = self
            .iter()
            .filter_map(|element| element.get_from_iter(i.clone()))
            .collect();

        // an empty Vec exists, but a path going through it found nothing
        if values.is_empty() && !i.is_terminal() {
            return None;
        }

        Some(FieldValue::Vector(values))
    }
}

#[cfg(test)]
mod test {
    use std::{path::PathBuf, str::FromStr};

    use gene_derive::{Event, FieldGetter};
    use serde::Deserialize;

    use super::*;

    macro_rules! path {
        ($p:literal) => {
            XPath::from_str($p).unwrap()
        };
    }

    #[derive(FieldGetter, Deserialize, Default)]
    #[getter(use_serde_rename)]
    struct LogData {
        some_float: f32,
        #[serde(rename = "serde_renamed")]
        some_string: String,
        #[getter(rename = "event_id")]
        id: i64,
        #[getter(skip)]
        #[allow(dead_code)]
        osef: u32,
        path: crate::RawPath<'static>,
    }

    // this is just a show case, it would be
    // shorter to set source = "test".into()
    #[inline]
    fn source() -> Cow<'static, str> {
        "test".into()
    }

    #[derive(Event, FieldGetter, Default)]
    #[event(id = self.data.id, source = source())]
    struct LogEntry<T>
    where
        T: Default,
    {
        name: String,
        data: LogData,
        t: T,
    }

    #[test]
    fn test_derive_event() {
        let entry = LogEntry::<i64> {
            name: "SomeLogEntry".into(),
            data: LogData {
                some_float: 4242.0,
                some_string: "some string".into(),
                id: 42,
                osef: 34,
                path: PathBuf::from("/absolute/path").into(),
            },
            t: 24,
        };

        assert_eq!(
            entry.get_from_path(&path!(".name")),
            Some("SomeLogEntry".into())
        );
        assert_eq!(
            entry.get_from_path(&path!(".data.some_float")),
            Some(4242.0.into())
        );

        // test that event id is generated correctly
        assert_eq!(entry.id(), 42);

        // check that #[event(rename)] worked
        assert_eq!(
            entry.get_from_path(&path!(".data.event_id")),
            Some(42i64.into())
        );
        // even if renamed we should still be able to reach via the real field name
        assert_eq!(entry.get_from_path(&path!(".data.id")), Some(42i64.into()));

        // check that #[serde(rename)] worked
        assert_eq!(
            entry.get_from_path(&path!(".data.serde_renamed")),
            Some("some string".into())
        );

        // check that #[event(skip)] worked
        assert_eq!(entry.get_from_path(&path!(".data.osef")), None,);

        assert_eq!(entry.get_from_path(&path!(".t")), Some(24.into()));

        // getting a RawPath must return a FieldValue::String
        assert_eq!(
            entry.get_from_path(&path!(".data.path")),
            Some("/absolute/path".into())
        );

        // checking that source function got generated properly
        assert_eq!(entry.source(), "test");
    }

    #[test]
    // test reproducing https://github.com/0xrawsec/gene-rs/issues/1
    fn test_option_bug() {
        #[derive(FieldGetter, Debug)]
        pub struct SomeStruct {
            some_value: u64,
        }

        #[derive(Event, FieldGetter, Debug)]
        #[event(id = 1, source = "whatever".into())]
        pub struct SomeEvent {
            pub type_id: String,
            pub data: Option<SomeStruct>,
        }

        let event = SomeEvent {
            type_id: "some_id".to_string(),
            data: Some(SomeStruct { some_value: 1 }),
        };

        assert_eq!(
            event.get_from_path(&path!(".type_id")),
            Some("some_id".into())
        );

        assert_eq!(
            event.get_from_path(&path!(".data.some_value")),
            Some(1u64.into())
        );

        // if value is not known, it must at least return FieldValue::Some
        assert!(event.get_from_path(&path!(".data")).is_some());
        // None must be returned if trying to get a non existing field
        assert!(event.get_from_path(&path!(".unknown")).is_none());
    }

    #[test]
    fn test_vec_field_getter() {
        // Test in a struct context
        #[derive(FieldGetter)]
        struct TestStruct {
            items: Vec<String>,
            numbers: Vec<i32>,
        }

        let test_struct = TestStruct {
            items: vec!["first".into(), "second".into()],
            numbers: vec![10, 20, 30],
        };

        // Test accessing vec fields directly
        assert!(test_struct
            .get_from_path(&path!(".items"))
            .unwrap()
            .is_vector());

        assert!(test_struct
            .get_from_path(&path!(".numbers"))
            .unwrap()
            .is_vector());

        // Test that nested access returns None (as expected by the implementation)
        assert!(test_struct.get_from_path(&path!(".items.0")).is_none());
        assert!(test_struct
            .get_from_path(&path!(".numbers.first"))
            .is_none());
    }

    #[derive(FieldGetter)]
    struct Hash {
        algorithm_id: u8,
        value: String,
    }

    #[derive(FieldGetter)]
    struct File {
        hashes: Vec<Hash>,
    }

    #[test]
    fn test_vec_of_structs_projects_path_on_each_element() {
        let file = File {
            hashes: vec![
                Hash {
                    algorithm_id: 1,
                    value: "d41d".into(),
                },
                Hash {
                    algorithm_id: 3,
                    value: "e3b0".into(),
                },
            ],
        };

        assert_eq!(
            file.get_from_path(&path!(".hashes.value")),
            Some(FieldValue::Vector(vec!["d41d".into(), "e3b0".into()]))
        );
        assert_eq!(
            file.get_from_path(&path!(".hashes.algorithm_id")),
            Some(FieldValue::Vector(vec![1u8.into(), 3u8.into()]))
        );
        assert!(file.get_from_path(&path!(".hashes")).unwrap().is_vector());
        assert_eq!(file.get_from_path(&path!(".hashes.unknown")), None);
    }

    #[test]
    fn test_vec_projection_keeps_elements_having_the_field() {
        let present = HashMap::from([("value".to_string(), "d41d".to_string())]);
        let missing = HashMap::from([("other".to_string(), "x".to_string())]);
        let elements = vec![present, missing];

        assert_eq!(
            elements.get_from_path(&path!(".value")),
            Some(FieldValue::Vector(vec!["d41d".into()]))
        );
    }

    #[test]
    fn test_vec_projection_on_empty_vec() {
        let file = File { hashes: vec![] };

        assert_eq!(
            file.get_from_path(&path!(".hashes")),
            Some(FieldValue::Vector(vec![]))
        );
        assert_eq!(file.get_from_path(&path!(".hashes.value")), None);
    }

    #[test]
    fn test_vec_projection_through_nested_vecs() {
        #[derive(FieldGetter)]
        struct Group {
            privileges: Vec<String>,
        }

        #[derive(FieldGetter)]
        struct User {
            groups: Vec<Group>,
        }

        let user = User {
            groups: vec![
                Group {
                    privileges: vec!["read".into(), "write".into()],
                },
                Group {
                    privileges: vec!["admin".into()],
                },
            ],
        };

        assert_eq!(
            user.get_from_path(&path!(".groups.privileges")),
            Some(FieldValue::Vector(vec![
                FieldValue::Vector(vec!["read".into(), "write".into()]),
                FieldValue::Vector(vec!["admin".into()]),
            ]))
        );
    }

    #[test]
    fn test_hashmap_field_getter() {
        use std::collections::HashMap;

        // Test direct HashMap implementation
        let mut map = HashMap::new();
        map.insert("name".to_string(), "test".to_string());

        // Test accessing existing keys
        assert_eq!(map.get_from_path(&path!(".name")), Some("test".into()));

        // Test accessing non-existing keys
        assert_eq!(map.get_from_path(&path!(".unknown")), None);

        // Test that nested access returns None (more than one segment)
        assert_eq!(map.get_from_path(&path!(".name.nested")), None);

        // Test in a struct context
        #[derive(FieldGetter)]
        struct TestStruct {
            data: HashMap<String, String>,
            metadata: HashMap<String, i32>,
        }

        let mut data_map = HashMap::new();
        data_map.insert("key1".to_string(), "value1".to_string());
        data_map.insert("key2".to_string(), "value2".to_string());

        let mut metadata_map = HashMap::new();
        metadata_map.insert("count".to_string(), 100);
        metadata_map.insert("size".to_string(), 200);

        let test_struct = TestStruct {
            data: data_map,
            metadata: metadata_map,
        };

        // Test accessing hashmap fields directly
        assert_eq!(
            test_struct.get_from_path(&path!(".data")),
            Some(FieldValue::Some)
        );
        assert_eq!(
            test_struct.get_from_path(&path!(".metadata")),
            Some(FieldValue::Some)
        );

        // Test accessing nested hashmap values
        assert_eq!(
            test_struct.get_from_path(&path!(".data.key1")),
            Some("value1".into())
        );
        assert_eq!(
            test_struct.get_from_path(&path!(".metadata.count")),
            Some(100i32.into())
        );

        // Test accessing non-existing nested keys
        assert_eq!(test_struct.get_from_path(&path!(".data.unknown")), None);
        assert_eq!(test_struct.get_from_path(&path!(".metadata.missing")), None);
    }

    #[test]
    fn test_regression_is_terminal_empty() {
        let iter = FieldNameIterator::from(&[] as &[Segment]);
        assert!(!iter.is_terminal());
    }

    #[test]
    fn test_field_name_iterator_skips_binders() {
        let path = XPath::from_str(".a[i].b.c[j]").unwrap();
        let mut iter = FieldNameIterator::from(&path);

        assert_eq!(iter.next_field_name(), Some("a"));
        assert!(!iter.is_terminal());
        assert_eq!(iter.next_field_name(), Some("b"));
        assert!(!iter.is_terminal());
        assert_eq!(iter.next_field_name(), Some("c"));
        assert!(iter.is_terminal());
        assert_eq!(iter.next_field_name(), None);
        assert!(!iter.is_terminal());
    }

    #[test]
    fn test_unbound_binder_behaves_like_projection() {
        #[derive(FieldGetter)]
        struct Hash {
            algorithm: String,
            value: String,
        }

        #[derive(FieldGetter)]
        struct File {
            hashes: Vec<Hash>,
        }

        let file = File {
            hashes: vec![
                Hash {
                    algorithm: "md5".into(),
                    value: "aaa".into(),
                },
                Hash {
                    algorithm: "sha1".into(),
                    value: "bbb".into(),
                },
            ],
        };

        assert_eq!(
            file.get_from_path(&path!(".hashes[i].value")),
            file.get_from_path(&path!(".hashes.value"))
        );
        assert_eq!(
            file.get_from_path(&path!(".hashes[i].algorithm")),
            Some(FieldValue::Vector(vec!["md5".into(), "sha1".into()]))
        );
    }

    fn get_bound<'f>(
        value: &'f impl FieldGetter<'f>,
        path: &XPath,
        bindings: &[Binding],
    ) -> Option<FieldValue<'f>> {
        value.get_from_iter(FieldNameIterator::with_bindings(path.segments(), bindings))
    }

    #[test]
    fn test_bound_binder_selects_element() {
        let file = File {
            hashes: vec![
                Hash {
                    algorithm_id: 1,
                    value: "d41d".into(),
                },
                Hash {
                    algorithm_id: 3,
                    value: "e3b0".into(),
                },
            ],
        };
        let bindings = [Binding::new(b'j', 0, 2), Binding::new(b'i', 1, 2)];

        assert_eq!(
            get_bound(&file, &path!(".hashes[i].value"), &bindings),
            Some("e3b0".into())
        );
        assert_eq!(
            get_bound(&file, &path!(".hashes[j].algorithm_id"), &bindings),
            Some(1u8.into())
        );
        assert_eq!(
            get_bound(&file, &path!(".hashes[k].value"), &bindings),
            file.get_from_path(&path!(".hashes.value"))
        );
        assert_eq!(
            get_bound(&file, &path!(".hashes[i].unknown"), &bindings),
            None
        );
    }

    #[test]
    fn test_bound_binder_out_of_range() {
        let file = File { hashes: vec![] };

        assert_eq!(
            get_bound(
                &file,
                &path!(".hashes[i].value"),
                &[Binding::new(b'i', 0, 0)]
            ),
            None
        );
    }

    #[test]
    fn test_bound_binder_is_used_once_in_nested_vecs() {
        #[derive(FieldGetter)]
        struct User {
            groups: Vec<Vec<String>>,
        }

        let user = User {
            groups: vec![vec!["read".into(), "write".into()], vec!["admin".into()]],
        };

        assert_eq!(
            get_bound(&user, &path!(".groups[i]"), &[Binding::new(b'i', 0, 2)]),
            Some(FieldValue::Vector(vec!["read".into(), "write".into()]))
        );
    }

    #[test]
    fn test_smart_pointer_field_getter() {
        #[derive(FieldGetter)]
        struct Inner {
            field: String,
            num: u64,
        }

        fn inner() -> Inner {
            Inner {
                field: "value".into(),
                num: 42,
            }
        }

        #[derive(FieldGetter)]
        struct Plain {
            inner: Inner,
        }

        #[derive(FieldGetter)]
        struct Outer {
            arc: Arc<Inner>,
            rc: Rc<Inner>,
            boxed: Box<Inner>,
            opt_some: Option<Arc<Inner>>,
            opt_none: Option<Arc<Inner>>,
            arc_str: Arc<str>,
            rc_str: Rc<str>,
            box_str: Box<str>,
        }

        let plain = Plain { inner: inner() };
        let outer = Outer {
            arc: Arc::new(inner()),
            rc: Rc::new(inner()),
            boxed: Box::new(inner()),
            opt_some: Some(Arc::new(inner())),
            opt_none: None,
            arc_str: "arc str".into(),
            rc_str: "rc str".into(),
            box_str: "box str".into(),
        };

        let xp = |s: String| XPath::from_str(&s).unwrap();
        for p in ["arc", "rc", "boxed", "opt_some"] {
            for f in ["field", "num"] {
                assert_eq!(
                    outer.get_from_path(&xp(format!(".{p}.{f}"))),
                    plain.get_from_path(&xp(format!(".inner.{f}")))
                );
            }
            assert_eq!(
                outer.get_from_path(&xp(format!(".{p}"))),
                plain.get_from_path(&path!(".inner"))
            );
            assert_eq!(outer.get_from_path(&xp(format!(".{p}.unknown"))), None);
        }

        assert_eq!(
            outer.get_from_path(&path!(".arc.field")),
            Some("value".into())
        );
        assert_eq!(outer.get_from_path(&path!(".arc.num")), Some(42u64.into()));

        assert_eq!(
            outer.get_from_path(&path!(".opt_none")),
            Some(FieldValue::None)
        );
        assert_eq!(
            outer.get_from_path(&path!(".opt_none.field")),
            Some(FieldValue::None)
        );

        assert_eq!(
            outer.get_from_path(&path!(".arc_str")),
            Some("arc str".into())
        );
        assert_eq!(
            outer.get_from_path(&path!(".rc_str")),
            Some("rc str".into())
        );
        assert_eq!(
            outer.get_from_path(&path!(".box_str")),
            Some("box str".into())
        );
        assert_eq!(outer.get_from_path(&path!(".arc_str.nested")), None);
    }

    #[cfg(feature = "uuid")]
    #[test]
    fn test_uuid_field_getter() {
        #[derive(FieldGetter)]
        struct WithUuid {
            id: uuid::Uuid,
        }

        let s = WithUuid {
            id: uuid::Uuid::from_u128(0x67e5504410b1426f9247bb680e5fe0c8),
        };

        assert_eq!(
            s.get_from_path(&path!(".id")),
            Some("67e55044-10b1-426f-9247-bb680e5fe0c8".into())
        );
        assert_eq!(s.get_from_path(&path!(".id.nested")), None);
    }
}
