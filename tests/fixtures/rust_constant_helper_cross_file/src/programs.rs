// Helpers that pick a program from a request value, called from safe.rs and
// vuln.rs.  The first two return only literals; the others can return the
// value they were given.

pub fn program_for(mode: &str) -> &'static str {
    match mode {
        "time" => "date",
        "load" => "uptime",
        _ => "true",
    }
}

pub fn lookup_tool(id: &str) -> Option<&'static str> {
    if id == "1" {
        Some("date")
    } else if id == "2" {
        Some("uptime")
    } else {
        None
    }
}

pub fn program_or_mode(mode: &str) -> &str {
    match mode {
        "time" => "date",
        _ => mode,
    }
}

pub fn tool_or_id(id: &str) -> Option<&str> {
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}

fn fill(dst: &mut String, src: &str) {
    dst.push_str(src);
}

// The mode is written into `program` through a borrow, which SSA does not
// see as a definition of `program`.
pub fn program_filled(mode: &str) -> String {
    let mut program = String::from("true");
    fill(&mut program, mode);
    if mode.is_empty() {
        "date".to_string()
    } else {
        program
    }
}
