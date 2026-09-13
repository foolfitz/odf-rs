use crate::diagnostic::{Diagnostic, PackageError, Result};
use std::fmt::{Display, Formatter};

/// A request path that has passed POSIX lexical validation and is safe to
/// hand to descriptor-relative APIs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequestPath(String);

impl RequestPath {
    pub fn parse(value: &str) -> Result<Self> {
        if value.is_empty()
            || value.starts_with('/')
            || value.ends_with('/')
            || value.contains('\0')
            || value.contains('\\')
            || value.contains(':')
        {
            return Err(PackageError::code("PATH_INVALID"));
        }

        let mut count = 0usize;
        for component in value.split('/') {
            count += 1;
            if component.is_empty() || matches!(component, "." | "..") {
                return Err(PackageError::code("PATH_INVALID"));
            }
            if component.as_bytes().len() > 255 {
                return Err(PackageError::new(
                    Diagnostic::error("PATH_COMPONENT_TOO_LONG").boundary(
                        "componentBytes",
                        component.len() as u64,
                        255,
                    ),
                ));
            }
        }
        if count > 64 {
            return Err(PackageError::new(
                Diagnostic::error("PATH_TOO_DEEP").boundary("pathComponents", count as u64, 64),
            ));
        }
        if value.as_bytes().len() > 4096 {
            return Err(PackageError::new(
                Diagnostic::error("PATH_TOO_LONG").boundary("pathBytes", value.len() as u64, 4096),
            ));
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn parent_and_leaf(&self) -> (&str, &str) {
        match self.0.rsplit_once('/') {
            Some((parent, leaf)) => (parent, leaf),
            None => (".", &self.0),
        }
    }
}

impl Display for RequestPath {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_relative_posix_path() {
        let path = RequestPath::parse("input/sample.odt").unwrap();
        assert_eq!(path.parent_and_leaf(), ("input", "sample.odt"));
        assert_eq!(
            RequestPath::parse("a.odt").unwrap().parent_and_leaf(),
            (".", "a.odt")
        );
    }

    #[test]
    fn rejects_escaping_and_ambiguous_paths() {
        for value in [
            "",
            "/tmp/a.odt",
            "../a.odt",
            "a/../b.odt",
            "a//b.odt",
            "a/./b.odt",
            "C:a.odt",
            "a\\b.odt",
            "a.odt/",
            "nul\0name.odt",
        ] {
            assert_eq!(
                RequestPath::parse(value).unwrap_err().to_string(),
                "PATH_INVALID",
                "{value:?}"
            );
        }
    }

    #[test]
    fn rejects_paths_that_are_too_deep() {
        let value = std::iter::repeat_n("a", 65).collect::<Vec<_>>().join("/");
        assert_eq!(
            RequestPath::parse(&value).unwrap_err().to_string(),
            "PATH_TOO_DEEP"
        );
    }

    #[test]
    fn fixed_seed_fuzz_of_ten_thousand_paths_does_not_panic_and_accepted_values_stay_confined() {
        let alphabet = b"abcXYZ019./\\:_-";
        let mut state = 0x6f64_6670_6831_u64;
        for _ in 0..10_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let len = (state as usize % 96) + 1;
            let mut value = String::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                value.push(alphabet[state as usize % alphabet.len()] as char);
            }
            if let Ok(path) = RequestPath::parse(&value) {
                assert!(!path.as_str().starts_with('/'));
                assert!(
                    !path
                        .as_str()
                        .split('/')
                        .any(|part| matches!(part, "" | "." | ".."))
                );
                assert!(!path.as_str().contains(['\\', ':', '\0']));
            }
        }
    }
}
