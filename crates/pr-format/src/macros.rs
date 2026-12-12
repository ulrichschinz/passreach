// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Declarative definitions of the CDDL shapes. Each macro produces the
//! struct and its `Schema` implementation from one field list, so the reader
//! and the writer cannot drift apart. A field is written `name: Type` when
//! the Rust type is its own codec, or `name: Type as Adapter` when a CDDL
//! constraint (size, range, count, nullability) is added.

/// The codec of a field: the adapter if one is given, else the type.
macro_rules! codec_of {
    ($ty:ty) => {
        $ty
    };
    ($ty:ty, $c:ty) => {
        $c
    };
}

/// Largest encoding of the header `[suite 0, struct_type]`, or 0.
macro_rules! header_max {
    () => {
        0usize
    };
    ($stype:literal) => {
        1usize + $crate::codec::string_max($stype.len())
    };
}

/// Number of header elements: 2 (`suite`, `struct_type`) or 0.
macro_rules! header_len {
    () => {
        0usize
    };
    ($stype:literal) => {
        2usize
    };
}

/// A closed array. With `: "struct-type"` it is an outer structure that
/// starts with `[suite, struct_type]`.
macro_rules! closed_array {
    (
        $(#[$meta:meta])*
        pub struct $name:ident $(: $stype:literal)? {
            $( $(#[$fmeta:meta])* pub $field:ident : $fty:ty $(as $fc:ty)? ),* $(,)?
        }
        $(check $check:path;)?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: $fty, )*
        }

        impl $crate::codec::Schema for $name {
            const MAX: usize = $crate::codec::sum(&[
                $crate::codec::head_len((header_len!($($stype)?) + [$(stringify!($field)),*].len()) as u64),
                header_max!($($stype)?),
                $( <codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::MAX, )*
            ]);

            fn read(
                r: &mut $crate::cbor::Reader<'_>,
            ) -> Result<Self, $crate::error::DecodeError> {
                const FIELDS: &[&str] = &[$(stringify!($field)),*];
                r.array_exact((header_len!($($stype)?) + FIELDS.len()) as u64)?;
                $( r.header($stype)?; )?
                $( let $field = <codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::read_value(r)?; )*
                let v = Self { $($field),* };
                $( $check(&v)?; )?
                Ok(v)
            }

            fn write(&self, w: &mut $crate::cbor::Writer) {
                const FIELDS: &[&str] = &[$(stringify!($field)),*];
                w.array(header_len!($($stype)?) + FIELDS.len());
                $( w.header($stype); )?
                $( <codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::write_value(&self.$field, w); )*
            }
        }
    };
}

/// Rust type of a map field: `req` keys are plain, `opt` keys are `Option`.
macro_rules! map_field_ty {
    (req, $ty:ty) => { $ty };
    (opt, $ty:ty) => { Option<$ty> };
}

/// Value of a map field after reading all entries.
macro_rules! map_finish {
    (req, $v:expr) => {
        $v.ok_or($crate::error::DecodeError::MissingKey)?
    };
    (opt, $v:expr) => {
        $v
    };
}

/// Number of entries a field contributes when written.
macro_rules! map_count {
    (req, $v:expr) => {
        1usize
    };
    (opt, $v:expr) => {
        usize::from($v.is_some())
    };
}

/// Write one entry of a closed map (keys are declared in ascending order).
macro_rules! map_put {
    (req, $w:expr, $key:literal, $v:expr, $c:ty) => {
        $w.uint($key);
        <$c as $crate::codec::Codec>::write_value($v, $w);
    };
    (opt, $w:expr, $key:literal, $v:expr, $c:ty) => {
        if let Some(x) = $v {
            $w.uint($key);
            <$c as $crate::codec::Codec>::write_value(x, $w);
        }
    };
}

/// Collect one encoded entry of an open map.
macro_rules! map_collect {
    (req, $e:expr, $key:literal, $v:expr, $c:ty) => {
        let mut sub = $crate::cbor::Writer::new();
        <$c as $crate::codec::Codec>::write_value($v, &mut sub);
        $e.push(($key, sub.finish()));
    };
    (opt, $e:expr, $key:literal, $v:expr, $c:ty) => {
        if let Some(x) = $v {
            let mut sub = $crate::cbor::Writer::new();
            <$c as $crate::codec::Codec>::write_value(x, &mut sub);
            $e.push(($key, sub.finish()));
        }
    };
}

/// A closed integer-keyed map: unknown keys are rejected. Keys must be
/// declared in ascending order; `req` keys are required, `opt` keys optional.
macro_rules! closed_map {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $( $(#[$fmeta:meta])* $kind:ident $key:literal => pub $field:ident : $fty:ty $(as $fc:ty)? ),* $(,)?
        }
        $(check $check:path;)?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: map_field_ty!($kind, $fty), )*
        }

        impl $crate::codec::Schema for $name {
            /// Every key present, each value at its largest.
            const MAX: usize = $crate::codec::sum(&[
                $crate::codec::head_len([$($key),*].len() as u64),
                $( $crate::codec::head_len($key), <codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::MAX, )*
            ]);

            fn read(
                r: &mut $crate::cbor::Reader<'_>,
            ) -> Result<Self, $crate::error::DecodeError> {
                let n = r.map()?;
                $( let mut $field: Option<<codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::Value> = None; )*
                for _ in 0..n {
                    match r.ukey()? {
                        $( $key => $field = Some(<codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::read_value(r)?), )*
                        _ => return Err($crate::error::DecodeError::UnknownKey),
                    }
                }
                let v = Self { $( $field: map_finish!($kind, $field), )* };
                $( $check(&v)?; )?
                Ok(v)
            }

            fn write(&self, w: &mut $crate::cbor::Writer) {
                let n = 0usize $( + map_count!($kind, self.$field) )*;
                w.map(n);
                $( map_put!($kind, w, $key, &self.$field, codec_of!($fty $(, $fc)?)); )*
            }
        }
    };
}

/// An open integer-keyed map (`* uint => any`): unknown entries are kept in
/// `unknown` and written back byte for byte. A known key must still have its
/// declared type.
macro_rules! open_map {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $( $(#[$fmeta:meta])* $kind:ident $key:literal => pub $field:ident : $fty:ty $(as $fc:ty)? ),* $(,)?
        }
        $(check $check:path;)?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: map_field_ty!($kind, $fty), )*
            /// Entries this version does not know, preserved byte for byte.
            pub unknown: $crate::codec::Unknown,
        }

        impl $crate::codec::Schema for $name {
            /// Unknown entries are not bounded by the CDDL.
            const MAX: usize = $crate::codec::UNBOUNDED;

            fn read(
                r: &mut $crate::cbor::Reader<'_>,
            ) -> Result<Self, $crate::error::DecodeError> {
                let n = r.map()?;
                $( let mut $field: Option<<codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::Value> = None; )*
                let mut unknown = $crate::codec::Unknown::new();
                for _ in 0..n {
                    match r.ukey()? {
                        $( $key => $field = Some(<codec_of!($fty $(, $fc)?) as $crate::codec::Codec>::read_value(r)?), )*
                        k => {
                            let raw = <$crate::codec::RawCbor as $crate::codec::Schema>::read(r)?;
                            unknown.insert(k, raw);
                        }
                    }
                }
                let v = Self { $( $field: map_finish!($kind, $field), )* unknown };
                $( $check(&v)?; )?
                Ok(v)
            }

            fn write(&self, w: &mut $crate::cbor::Writer) {
                let mut e: alloc::vec::Vec<(u64, alloc::vec::Vec<u8>)> = alloc::vec::Vec::new();
                $( map_collect!($kind, e, $key, &self.$field, codec_of!($fty $(, $fc)?)); )*
                for (k, v) in &self.unknown {
                    e.push((*k, v.as_bytes().to_vec()));
                }
                // Encoded unsigned integers sort bytewise like their values;
                // a stable sort keeps a shadowing duplicate visible to the
                // self-check of `encode`.
                e.sort_by_key(|x| x.0);
                w.map(e.len());
                for (k, v) in &e {
                    w.uint(*k);
                    w.raw(v);
                }
            }
        }
    };
}

/// A text enumeration (`"a" / "b" / …`).
macro_rules! text_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $text:literal ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )*
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [Self] = &[$(Self::$variant),*];

            /// The text as encoded.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $text, )*
                }
            }

            /// The value named `s`, if any.
            #[must_use]
            pub fn from_name(s: &str) -> Option<Self> {
                match s {
                    $( $text => Some(Self::$variant), )*
                    _ => None,
                }
            }
        }

        impl $crate::codec::Schema for $name {
            const MAX: usize = $crate::codec::largest(&[$( $crate::codec::string_max($text.len()) ),*]);

            fn read(
                r: &mut $crate::cbor::Reader<'_>,
            ) -> Result<Self, $crate::error::DecodeError> {
                Self::from_name(r.text()?).ok_or($crate::error::DecodeError::InvalidValue)
            }
            fn write(&self, w: &mut $crate::cbor::Writer) {
                w.text(self.name());
            }
        }
    };
}

/// Implements [`crate::Wire`] for every listed structure and builds the
/// name registry (`crate::registry`). `MAX_BYTES` is the largest encoding
/// the CDDL allows (`Schema::MAX`), capped by the given ceiling (ADR 0522).
macro_rules! wire {
    ( $( $name:ident => $max:expr ),* $(,)? ) => {
        $(
            impl $crate::codec::Wire for $name {
                const NAME: &'static str = stringify!($name);
                const MAX_BYTES: usize = $crate::codec::min(<$name as $crate::codec::Schema>::MAX, $max);
                fn decode(bytes: &[u8]) -> Result<Self, $crate::error::DecodeError> {
                    $crate::codec::decode_top(bytes, Self::MAX_BYTES, $max)
                }
                fn encode(&self) -> Result<alloc::vec::Vec<u8>, $crate::error::EncodeError> {
                    $crate::codec::encode_top(self, Self::MAX_BYTES, $max)
                }
            }
        )*

        /// Every structure of `spec/cddl/` that `pr-format` implements, by
        /// CDDL rule name.
        pub const STRUCTURES: &[&str] = &[$(stringify!($name)),*];

        /// Decode `bytes` as the structure called `name` and encode the
        /// result again. `None` if `name` is not a structure.
        #[must_use]
        pub fn roundtrip(name: &str, bytes: &[u8]) -> Option<Roundtrip> {
            match name {
                $( stringify!($name) => Some(run::<$name>(bytes)), )*
                _ => None,
            }
        }

        /// `Wire::MAX_BYTES` of the structure called `name`.
        #[must_use]
        pub fn max_bytes(name: &str) -> Option<usize> {
            match name {
                $( stringify!($name) => Some(<$name as $crate::codec::Wire>::MAX_BYTES), )*
                _ => None,
            }
        }

        /// Decode `bytes` as the structure called `name` and render the value
        /// with `Debug`, as a log line would show it. Secret values appear as
        /// their length only (ADR 0523). `None` if `name` is not a structure.
        #[must_use]
        pub fn describe(name: &str, bytes: &[u8]) -> Option<Result<alloc::string::String, $crate::error::DecodeError>> {
            match name {
                $( stringify!($name) => Some($name::decode(bytes).map(|v| alloc::format!("{v:?}"))), )*
                _ => None,
            }
        }
    };
}
