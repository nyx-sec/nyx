use crate::cfg::*;

/// Follow only control statements and preprocessor alternatives. A macro
/// statement or a returned expression of unknown provenance ends the proof.
pub(in crate::cfg) fn returns_literal_text(function: Node) -> bool {
    if function.fkind() != "function_definition" {
        return false;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    let mut work = vec![body];
    let mut returned = false;
    while let Some(n) = work.pop() {
        match n.fkind() {
            "return_statement" => {
                let mut cursor = n.walk();
                let mut values = n.named_children(&mut cursor).filter(|c| !c.is_extra());
                let Some(value) = values.next() else {
                    return false;
                };
                if values.next().is_some()
                    || !(value.fkind() == "string_literal"
                        || value.fkind() == "concatenated_string" && {
                            let mut c = value.walk();
                            value
                                .named_children(&mut c)
                                .filter(|n| !n.is_extra())
                                .all(|n| n.fkind() == "string_literal")
                        })
                {
                    return false;
                }
                returned = true;
            }
            "break_statement" => {}
            "compound_statement" | "if_statement" | "else_clause" | "switch_statement"
            | "case_statement" | "preproc_if" | "preproc_ifdef" | "preproc_else"
            | "preproc_elif" => {
                let mut c = n.walk();
                if c.goto_first_child() {
                    loop {
                        let child = c.node();
                        if child.is_named()
                            && !child.is_extra()
                            && !matches!(c.field_name(), Some("condition" | "name" | "value"))
                        {
                            work.push(child);
                        }
                        if !c.goto_next_sibling() {
                            break;
                        }
                    }
                }
            }
            _ => return false,
        }
    }
    returned
}
