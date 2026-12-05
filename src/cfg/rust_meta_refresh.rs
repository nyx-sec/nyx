//! The destination of a standalone HTML refresh declaration.
//! Other HTML contexts require tokenizer state, including comments and raw text.
fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c')
}

pub(super) fn destination(text: &str, hole: &str) -> bool {
    let Some(tag) = text
        .trim_matches(space)
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
    else {
        return false;
    };
    let Some((element, mut attrs)) = tag.split_once(space) else {
        return false;
    };
    if !element.eq_ignore_ascii_case("meta") {
        return false;
    }
    let mut refresh = None;
    let mut content = None;
    loop {
        attrs = attrs.trim_start_matches(space);
        if attrs.is_empty() || attrs == "/" {
            break;
        }
        let end = attrs
            .find(|c| space(c) || matches!(c, '=' | '/'))
            .unwrap_or(attrs.len());
        let (key, rest) = attrs.split_at(end);
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
        {
            return false;
        }
        let (value, tail) = if let Some(value) = rest.trim_start_matches(space).strip_prefix('=') {
            let value = value.trim_start_matches(space);
            match value.chars().next() {
                Some(quote @ ('\'' | '"')) => {
                    let Some(parts) = value[1..].split_once(quote) else {
                        return false;
                    };
                    parts
                }
                Some(_) => {
                    value.split_at(value.find(|c| space(c) || c == '>').unwrap_or(value.len()))
                }
                None => return false,
            }
        } else {
            ("", rest)
        };
        if !tail.is_empty() && !tail.starts_with(space) && tail != "/" {
            return false;
        }
        // HTML keeps the first occurrence of a duplicate attribute.
        if key.eq_ignore_ascii_case("http-equiv") {
            refresh.get_or_insert(value);
        } else if key.eq_ignore_ascii_case("content") {
            content.get_or_insert(value);
        }
        attrs = tail;
    }
    if !refresh.is_some_and(|v| v.eq_ignore_ascii_case("refresh")) {
        return false;
    }
    let Some(content) = content else {
        return false;
    };
    let content = content.trim_start_matches(space);
    let url = content.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    if url.len() == content.len() || !url.starts_with(|c| space(c) || matches!(c, ',' | ';')) {
        return false;
    }
    let url = url.trim_start_matches(space);
    let url = url
        .strip_prefix([',', ';'])
        .unwrap_or(url)
        .trim_matches(space);
    let target = match url.split_once('=') {
        Some((name, value)) if name.trim_end_matches(space).eq_ignore_ascii_case("url") => {
            value.trim_start_matches(space)
        }
        _ => url,
    };
    let target = if let Some(quote @ ('\'' | '"')) = target.chars().next() {
        let quoted = &target[1..];
        quoted.split(quote).next().unwrap_or_default()
    } else {
        target
    };
    target == hole
}
