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
        let Some(end) = attrs.find(|c| space(c) || c == '=') else {
            return false;
        };
        let (key, rest) = attrs.split_at(end);
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
        let Some(value) = rest
            .trim_start_matches(space)
            .strip_prefix('=')
            .map(|s| s.trim_start_matches(space))
        else {
            return false;
        };
        let (value, tail) = match value.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                let Some((v, t)) = value[1..].split_once(quote) else {
                    return false;
                };
                (v, t)
            }
            Some(_) => value.split_at(value.find(space).unwrap_or(value.len())),
            None => return false,
        };
        if !tail.is_empty() && !tail.starts_with(space) && tail != "/" {
            return false;
        }
        if key.eq_ignore_ascii_case("http-equiv") {
            if refresh.replace(value).is_some() {
                return false;
            }
        } else if key.eq_ignore_ascii_case("content") && content.replace(value).is_some() {
            return false;
        }
        attrs = tail;
    }
    if !refresh.is_some_and(|v| v.eq_ignore_ascii_case("refresh")) {
        return false;
    }
    let Some((seconds, url)) = content.and_then(|s| s.split_once([';', ','])) else {
        return false;
    };
    let duration = seconds.trim_matches(space);
    if duration.is_empty() || !duration.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let url = url.trim_matches(space);
    let target = match url.split_once('=') {
        Some((name, value)) if name.trim_end_matches(space).eq_ignore_ascii_case("url") => {
            value.trim_start_matches(space)
        }
        _ => url,
    };
    target == hole
}
