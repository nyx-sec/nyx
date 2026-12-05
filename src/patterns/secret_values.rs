//! Embedded credentials in connection literals. Match the entire connection
//! value so text that merely describes a password field stays quiet.

mod pem;
pub(super) use pem::contains_private_key_material;

/// Passwords may be weak, but placeholders and substitutions do not store one.
fn literal_password(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    !lower.is_empty()
        && !matches!(
            lower.as_str(),
            "password"
                | "passwd"
                | "pwd"
                | "pass"
                | "secret"
                | "changeme"
                | "change_me"
                | "change-me"
                | "redacted"
                | "replace_me"
                | "replace-me"
                | "placeholder"
                | "your-password"
                | "yourpassword"
        )
        && !lower
            .strip_prefix('%')
            .and_then(|s| s.strip_suffix('%'))
            .is_some_and(|name| {
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        && !lower.starts_with('$')
        && !lower.contains(['{', '}', '<', '>'])
        && !lower.contains("$(")
        && !lower.contains("${")
        && !lower.bytes().all(|b| matches!(b, b'*' | b'x' | b'-'))
        && !lower.contains("your_password")
        && !contains_format_argument(value)
}

/// Indexed and padded Go directives can fill the whole password at runtime.
/// Percent escapes in URLs are decoded separately before checking the value.
fn contains_format_argument(value: &str) -> bool {
    let mut bytes = value.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            continue;
        }
        if bytes.next_if_eq(&b'%').is_some() {
            continue;
        }
        while bytes
            .next_if(|b| b.is_ascii_digit() || b"[]#+- .*".contains(b))
            .is_some()
        {}
        if bytes
            .peek()
            .is_some_and(|b| b"vTtbcdoOxXUeEfFgGspq".contains(b))
        {
            return true;
        }
    }
    false
}

fn uri_password(value: &str, formatted: bool) -> bool {
    let Some((scheme, remainder)) = value.split_once("://") else {
        return false;
    };
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        || value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    // Go's net/url.parseAuthority splits at the last at sign, allowing
    // passwords with an unescaped at sign in an otherwise valid authority.
    let Some((user_info, server)) = authority.rsplit_once('@') else {
        return false;
    };
    let Some((user, password)) = user_info.split_once(':') else {
        return false;
    };
    let valid_user_info = user_info
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:%@".contains(&b));
    let mut user_bytes = user.bytes();
    while let Some(byte) = user_bytes.next() {
        if byte == b'%'
            && !(user_bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                && user_bytes.next().is_some_and(|b| b.is_ascii_hexdigit()))
        {
            if formatted && contains_format_argument(user) {
                break;
            }
            return false;
        }
    }
    if !valid_user_info
        || !valid_server(server)
        || (formatted && contains_format_argument(password))
    {
        return false;
    }
    // A percent-encoded special character is part of the password. A
    // format verb or an encoded placeholder must keep its usual meaning.
    if !password.contains('%') {
        return literal_password(password);
    }
    let mut decoded = Vec::with_capacity(password.len());
    let mut bytes = password.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let Some(hi) = bytes.next().and_then(|b| char::from(b).to_digit(16)) else {
                return false;
            };
            let Some(lo) = bytes.next().and_then(|b| char::from(b).to_digit(16)) else {
                return false;
            };
            decoded.push((hi * 16 + lo) as u8);
        } else {
            decoded.push(byte);
        }
    }
    std::str::from_utf8(&decoded).is_ok_and(literal_password)
}

fn valid_server(server: &str) -> bool {
    if let Some(rest) = server.strip_prefix('[') {
        let Some((address, suffix)) = rest.split_once(']') else {
            return false;
        };
        return address.parse::<std::net::Ipv6Addr>().is_ok()
            && (suffix.is_empty()
                || suffix
                    .strip_prefix(':')
                    .is_some_and(|p| p.parse::<u16>().is_ok()));
    }
    let host = if let Some((host, port)) = server.split_once(':') {
        if port.parse::<u16>().is_err() {
            return false;
        }
        host
    } else {
        server
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Parse complete key/value fields. Require a connection field as well as
/// the password so log text and a lone password label cannot qualify.
fn dsn_password(value: &str) -> bool {
    if !value.contains('=') {
        return false;
    }
    let mut rest = value;
    let mut secret = false;
    let mut connection = false;
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ';');
        if rest.is_empty() {
            break;
        }
        let Some(key_end) = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_') else {
            return false;
        };
        if key_end == 0 {
            return false;
        }
        let key = &rest[..key_end];
        let Some(field) = rest[key_end..].trim_start().strip_prefix('=') else {
            return false;
        };
        rest = field.trim_start();
        let val;
        if rest.starts_with(['\'', '"']) {
            let delimiter = rest.as_bytes()[0];
            let content = &rest[1..];
            let mut escaped = false;
            let Some(end) = content.bytes().position(|b| {
                let close = b == delimiter && !escaped;
                escaped = b == b'\\' && !escaped;
                close
            }) else {
                return false;
            };
            val = &content[..end];
            rest = &content[end + 1..];
            if !rest.is_empty() && !rest.starts_with(|c: char| c.is_ascii_whitespace() || c == ';')
            {
                return false;
            }
        } else {
            let end = rest
                .find(|c: char| c.is_ascii_whitespace() || c == ';')
                .unwrap_or(rest.len());
            val = &rest[..end];
            rest = &rest[end..];
        }
        match key.to_ascii_lowercase().as_str() {
            "password" | "pwd" | "passwd" => secret = literal_password(val),
            "host" | "hostaddr" | "server" | "port" | "dbname" | "database" | "user" | "uid"
            | "driver" | "dsn" => connection |= !val.is_empty(),
            _ => {}
        }
    }
    connection && secret
}

pub(super) fn has_connection_password(value: &str, formatted: bool) -> bool {
    uri_password(value, formatted) || dsn_password(value)
}
