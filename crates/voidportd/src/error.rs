// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

#[must_use]
pub fn render(error: &dyn std::error::Error) -> String {
    let mut rendered = error.to_string();
    let mut current = error.source();
    while let Some(source) = current {
        rendered.push_str(": ");
        rendered.push_str(&source.to_string());
        current = source.source();
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("outer")]
    struct Outer {
        #[source]
        source: Inner,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("inner")]
    struct Inner {
        #[source]
        source: std::io::Error,
    }

    #[test]
    fn every_source_is_rendered_in_order() {
        let error = Outer {
            source: Inner {
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            },
        };
        assert_eq!(render(&error), "outer: inner: permission denied");
    }
}
