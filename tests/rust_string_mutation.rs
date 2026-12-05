mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

#[test]
fn rust_string_mutation_changes_later_reads_of_the_receiver() {
    let cases = [
        (
            "append",
            true,
            "",
            "",
            "let mut out = String::new(); out.push_str(&part); std::fs::read(out);",
        ),
        (
            "literal",
            false,
            "",
            "",
            "let mut out = String::new(); out.push_str(\"leaf\"); std::fs::read(out);",
        ),
        (
            "keep_old",
            true,
            "",
            "",
            "let mut out: String = part; out.push_str(\"leaf\"); std::fs::read(out);",
        ),
        (
            "clear",
            false,
            "",
            "",
            "let mut out: String = part; out.clear(); std::fs::read(out);",
        ),
        (
            "copy",
            true,
            "",
            "",
            "let mut out: String = part; let saved = out.clone(); out.clear(); std::fs::read(saved);",
        ),
        (
            "prior",
            false,
            "",
            "",
            "let mut out = String::new(); std::fs::read(&out); out.push_str(&part);",
        ),
        (
            "both_clear",
            false,
            "",
            ", flag: bool",
            "let mut out: String = part; if flag { out.clear(); } else { out.clear(); } std::fs::read(out);",
        ),
        (
            "maybe_clear",
            true,
            "",
            ", flag: bool",
            "let mut out: String = part; if flag { out.clear(); } std::fs::read(out);",
        ),
        (
            "maybe_append",
            true,
            "",
            ", flag: bool",
            "let mut out = String::new(); if flag { out.push_str(&part); } std::fs::read(out);",
        ),
        (
            "branch_tail",
            true,
            "",
            ", flag: bool",
            "let mut out = String::new(); if flag { out.push_str(&part) } std::fs::read(out);",
        ),
        (
            "unrelated_pattern",
            true,
            "",
            "",
            "let mut out = String::new(); let (a, b) = (1, 2); out.push_str(&part); std::fs::read(out);",
        ),
        (
            "far",
            true,
            "",
            "",
            "let mut out = String::new(); /* gap */ out.push_str(&part); std::fs::read(out);",
        ),
        (
            "comment_arg",
            true,
            "",
            "",
            "let mut out = String::new(); out.push_str(/* input */ &part); std::fs::read(out);",
        ),
        (
            "wrapped_arg",
            true,
            "",
            "",
            "let mut out = String::new(); out.push_str((&part)); std::fs::read(out);",
        ),
        (
            "as_str",
            true,
            "",
            "",
            "let mut out = String::new(); out.push_str(part.as_str()); std::fs::read(out);",
        ),
        (
            "ctor_lit",
            true,
            "",
            "",
            "let mut out = \"text\".to_owned(); out.push_str(&part); std::fs::read(out);",
        ),
        (
            "param",
            true,
            "",
            ", mut out: String",
            "out.push_str(&part); std::fs::read(out);",
        ),
        (
            "inferred_clone",
            true,
            "",
            "",
            "let clean = String::new(); let mut out = clean.clone(); out.push_str(&part); std::fs::read(out);",
        ),
        (
            "literal_after_clear",
            false,
            "",
            "",
            "let mut out: String = part; out.clear(); out.push_str(\"base\"); std::fs::read(out);",
        ),
        (
            "fresh_after_clear",
            true,
            "",
            "",
            "let mut out: String = part; out.clear(); let tail: String = r.param(\"delta\"); out.push_str(&tail); std::fs::read(out);",
        ),
        (
            "unrelated_field",
            true,
            "",
            "",
            "let mut both = (part, String::new()); both.1.clear(); std::fs::read(both.0);",
        ),
        (
            "alias_append",
            true,
            "",
            "",
            "let mut out = String::new(); let alias = &mut out; alias.push_str(&part); std::fs::read(out);",
        ),
        (
            "alias_clear",
            false,
            "",
            "",
            "let mut out: String = part; let alias = &mut out; alias.clear(); std::fs::read(out);",
        ),
        (
            "custom",
            false,
            "struct Buffer(String); impl Buffer { fn push_str(&mut self, _: &str) {} }",
            "",
            "let mut out = Buffer(String::new()); out.push_str(&part); std::fs::read(out.0);",
        ),
        (
            "custom_clear",
            true,
            "struct Buffer(String); impl Buffer { fn clear(&mut self) {} }",
            "",
            "let mut out = Buffer(part); out.clear(); std::fs::read(out.0);",
        ),
        (
            "shadowed_outer",
            true,
            "",
            "",
            "let mut out: String = part; { let mut out = String::new(); out.clear(); } std::fs::read(out);",
        ),
        (
            "shadowed_clean",
            false,
            "",
            "",
            "let mut out = String::new(); { let mut out = String::new(); out.push_str(&part); } std::fs::read(out);",
        ),
        (
            "raw",
            true,
            "",
            "",
            "let mut r#out = String::new(); out.push_str(&part); std::fs::read(r#out);",
        ),
        (
            "field_arg",
            true,
            "struct Holder { text: String }",
            "",
            "let mut out = String::new(); let wrap = Holder { text: part }; out.push_str(&wrap.text); std::fs::read(out);",
        ),
        (
            "cb_clear",
            true,
            "",
            "",
            "let mut out: String = part; let f = || out.clear(); std::fs::read(out);",
        ),
        (
            "add_char",
            true,
            "",
            "",
            "let mut out = String::new(); let mark = part.chars().next().unwrap(); out.push(mark); std::fs::read(out);",
        ),
        (
            "irrelevant_attribute",
            true,
            "#[derive(Clone)] struct Empty;",
            "",
            "let mut out = String::new(); out.push_str(&part); std::fs::read(out);",
        ),
        (
            "unqualified_import",
            true,
            "use std::string::String;",
            "",
            "let mut out = String::new(); out.push_str(&part); std::fs::read(out);",
        ),
        (
            "trait_noop",
            true,
            "trait Keep { fn clear(self); } impl Keep for &String {fn clear(self){}}",
            "",
            "let mut out: String = part; (&out).clear(); std::fs::read(out);",
        ),
        (
            "member_append",
            true,
            "struct Holder { text:String }",
            "",
            "let mut data = Holder { text: String::new() }; data.text.push_str(&part); std::fs::read(data.text);",
        ),
        (
            "unit_result",
            false,
            "",
            "",
            "let mut out = String::new(); let result = out.push_str(&part); let _ = result; std::fs::read(\"fixed\");",
        ),
        (
            "unit_writeback",
            true,
            "",
            "",
            "let mut out = String::new(); let _ = out.push_str(&part); std::fs::read(out);",
        ),
        (
            "reassigned",
            false,
            "",
            "",
            "let mut out = String::new(); out.push_str(&part); out = String::new(); std::fs::read(out);",
        ),
        (
            "field_safe_sibling",
            false,
            "struct Pair { clean:String, dirty:String }",
            "",
            "let mut out = String::new(); let wrap = Pair { clean: String::new(), dirty: part }; out.push_str(&wrap.clean); std::fs::read(out);",
        ),
        (
            "field_old_tainted",
            true,
            "struct Pair { first:String, second:String }",
            "",
            "let mut wrap = Pair { first: part, second: String::new() }; wrap.second.clear(); std::fs::read(wrap.first);",
        ),
        (
            "field_write_sibling",
            false,
            "struct Pair { first:String, second:String }",
            "",
            "let mut wrap = Pair { first: String::new(), second: String::new() }; wrap.first.push_str(&part); std::fs::read(wrap.second);",
        ),
        (
            "field_clear",
            false,
            "struct Holder { text:String }",
            "",
            "let mut wrap = Holder { text: part }; wrap.text.clear(); std::fs::read(wrap.text);",
        ),
        (
            "alias_read",
            true,
            "",
            "",
            "let mut out = String::new(); let alias = &mut out; alias.push_str(&part); std::fs::read(&*alias);",
        ),
        (
            "alias_read_clear",
            false,
            "",
            "",
            "let mut out: String = part; let alias = &mut out; alias.clear(); std::fs::read(&*alias);",
        ),
        (
            "alias_shadow",
            true,
            "",
            "",
            "let mut out = String::new(); let alias = &mut out; let mut out = String::new(); alias.push_str(&part); std::fs::read(&*alias);",
        ),
        (
            "alias_shadow_new",
            false,
            "",
            "",
            "let mut out = String::new(); let alias = &mut out; let mut out = String::new(); alias.push_str(&part); std::fs::read(out);",
        ),
        (
            "copied_ref",
            true,
            "",
            "",
            "let mut out = String::new(); let a = &mut out; let b = a; b.push_str(&part); std::fs::read(out);",
        ),
        (
            "inner_arg_copy",
            false,
            "",
            "",
            "let mut out: String = part; let mut clean = String::new(); {let part = String::new(); clean.push_str(&part);} std::fs::read(clean);",
        ),
        (
            "literal_copy",
            false,
            "",
            "",
            "let mut out = String::new(); let old = out.clone(); out.push_str(&part); std::fs::read(old);",
        ),
        (
            "field_reassigned",
            false,
            "struct Holder { text:String }",
            "",
            "let mut wrap = Holder {text:String::new()}; wrap.text.push_str(&part); wrap = Holder {text:String::new()}; std::fs::read(wrap.text);",
        ),
        (
            "shadow_other_object",
            true,
            "struct Buffer(String); impl Buffer { fn clear(&mut self) {} }",
            "",
            "let mut out: String = part; { let mut out = Buffer(String::new()); out.clear(); } std::fs::read(out);",
        ),
        (
            "ignored_return",
            false,
            "",
            "",
            "let mut out = String::new(); let unit = out.push_str(&part); std::fs::read(format!(\"{unit:?}\"));",
        ),
        (
            "direct_source",
            true,
            "",
            "",
            "let mut out = String::new(); out.push_str(&r.param(\"input\")); std::fs::read(out);",
        ),
        (
            "custom_push_result",
            false,
            "fn filter(_: &str) -> &str { \"fixed\" }",
            "",
            "let mut out = String::new(); out.push_str(filter(&part)); std::fs::read(out);",
        ),
        (
            "custom_str_receiver",
            false,
            "struct Wrap(String); impl Wrap { fn as_str(&self) -> &str { \"fixed\" } }",
            "",
            "let mut out = String::new(); let text = Wrap(part); out.push_str(text.as_str()); std::fs::read(out);",
        ),
        (
            "macro_clear",
            true,
            "macro_rules! ignore { ($e:expr) => { () } }",
            "",
            "let mut out: String = part; ignore!(out.clear()); std::fs::read(out);",
        ),
        (
            "unit_shadow",
            false,
            "",
            "",
            "let mut out = String::new(); let out = out.push_str(&part); std::fs::read(format!(\"{out:?}\"));",
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, detected, items, parameters, body) in cases {
        let body = body.replace("/* gap */", &"let _ = 0; ".repeat(65));
        let file = format!("{name}.rs");
        let source = format!(
            "{items}\nfn view(r: &local::WebRequest, reply: &mut local::WebResponse{parameters}) {{ let part: String = r.param(\"input\"); {body} }}"
        );
        std::fs::write(dir.path().join(&file), source).unwrap();
        if detected {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}
