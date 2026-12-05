//! `nyx rules` subcommand.
//!
//! Surfaces the rule registry from the terminal so users can enumerate
//! the same content that the dashboard's `/api/rules` endpoint and the
//! browser's Rules page show.  The output composes built-in cap-class
//! entries (one per `Cap` with a canonical rule id), per-language label
//! rules (sink/source/sanitizer), gated sinks, and any custom rules
//! defined in the user's config.

use crate::cli::RulesAction;
use crate::errors::NyxResult;
use crate::labels::{self, RuleInfo};
use crate::utils::config::{Config, RuleKind};
use console::{Term, measure_text_width, style};
use std::collections::BTreeMap;

pub fn handle(action: RulesAction, config: &Config) -> NyxResult<()> {
    match action {
        RulesAction::List {
            lang,
            kind,
            class_only,
            no_class,
            json: as_json,
        } => list(
            config,
            lang.as_deref(),
            kind.as_deref(),
            class_only,
            no_class,
            as_json,
        ),
    }
}

fn list(
    config: &Config,
    lang_filter: Option<&str>,
    kind_filter: Option<&str>,
    class_only: bool,
    no_class: bool,
    as_json: bool,
) -> NyxResult<()> {
    let mut rules = labels::enumerate_builtin_rules();

    // Apply disabled-rules overlay so the CLI matches the dashboard view.
    for rule in &mut rules {
        rule.apply_enabled_config(config);
    }

    // Append custom rules from config.  Mirrors the projection in
    // `src/server/routes/rules.rs::build_rule_list`.
    for (cfg_lang, lang_cfg) in &config.analysis.languages {
        let canonical = labels::canonical_lang(cfg_lang);
        for cr in &lang_cfg.rules {
            let kind_str = match cr.kind {
                RuleKind::Source => "source",
                RuleKind::Sanitizer => "sanitizer",
                RuleKind::Sink => "sink",
            };
            let id = labels::custom_rule_id(canonical, kind_str, &cr.matchers);
            let first = cr.matchers.first().map(|s| s.as_str()).unwrap_or("?");
            let title = format!("{} (custom {})", first, kind_str);
            let cap = cr.cap.to_cap();
            let enabled = !config.analysis.disabled_rules.contains(&id);
            rules.push(RuleInfo {
                required_setting: None,
                id,
                title,
                language: canonical.to_string(),
                kind: kind_str.to_string(),
                cap: labels::cap_to_name(cap).to_string(),
                cap_bits: cap.bits(),
                matchers: cr.matchers.clone(),
                case_sensitive: cr.case_sensitive,
                is_custom: true,
                is_gated: false,
                is_class: false,
                emission_active: true,
                enabled,
            });
        }
    }

    // Filter.
    let lang_filter_canonical = lang_filter.map(labels::canonical_lang);
    rules.retain(|r| {
        if class_only && !r.is_class {
            return false;
        }
        if no_class && r.is_class {
            return false;
        }
        if let Some(want) = lang_filter_canonical {
            // Cap-class entries (`language == "all"`) are language-agnostic;
            // surface them alongside any language filter unless explicitly
            // suppressed via `--no-class`.
            if r.language != want && r.language != "all" {
                return false;
            }
        }
        if let Some(want) = kind_filter
            && !r.kind.eq_ignore_ascii_case(want)
        {
            return false;
        }
        true
    });

    if as_json {
        let body = serde_json::to_string_pretty(&rules)
            .map_err(|e| crate::errors::NyxError::Msg(format!("rules JSON serialise: {e}")))?;
        println!("{body}");
        return Ok(());
    }

    print!(
        "{}",
        render_text(&rules, usize::from(Term::stdout().size().1))
    );
    Ok(())
}

fn render_text(rules: &[RuleInfo], width: usize) -> String {
    if rules.is_empty() {
        return "No rules match the supplied filters.\n".into();
    }

    let rule_noun = if rules.len() == 1 { "rule" } else { "rules" };
    let mut out = format!("{}  {} {rule_noun}\n", style("Rules").bold(), rules.len());
    let mut classes = Vec::new();
    let mut labels: BTreeMap<&str, Vec<&RuleInfo>> = BTreeMap::new();
    let mut custom: BTreeMap<&str, Vec<&RuleInfo>> = BTreeMap::new();
    for rule in rules {
        if rule.is_class {
            classes.push(rule);
        } else if rule.is_custom {
            custom.entry(&rule.language).or_default().push(rule);
        } else {
            labels.entry(&rule.language).or_default().push(rule);
        }
    }

    if !classes.is_empty() {
        out.push_str(&format!(
            "\n{}\n",
            style("Vulnerability classes").cyan().bold()
        ));
        for rule in classes {
            render_class_row(&mut out, rule);
        }
    }

    for (title, groups) in [("Built-in label rules", labels), ("Custom rules", custom)] {
        if groups.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{}\n", style(title).cyan().bold()));
        for (language, rules) in groups {
            out.push_str(&format!("  {}\n", style(language).bold()));
            for rule in rules {
                render_label_row(&mut out, rule, width);
            }
        }
    }
    out
}

fn render_class_row(out: &mut String, rule: &RuleInfo) {
    out.push_str(&format!(
        "  {}  {} · {}",
        style(&rule.id).bold(),
        rule.title,
        rule.cap,
    ));
    if !rule.enabled {
        out.push_str(" · disabled");
    }
    // Forward-declared classes still emit under taint-unsanitised-flow.
    if !rule.emission_active {
        out.push_str(&format!(" · {}", style("forward-declared").yellow()));
    }
    if let Some(setting) = rule.required_setting {
        out.push_str(&format!(" · requires {setting}"));
    }
    out.push('\n');
}

fn render_label_row(out: &mut String, rule: &RuleInfo, width: usize) {
    out.push_str(&format!(
        "    {}  {} · {}",
        style(&rule.id).bold(),
        rule.kind,
        rule.cap,
    ));
    if !rule.enabled {
        out.push_str(" · disabled");
    }
    if rule.is_gated {
        out.push_str(&format!(" · {}", style("gated").magenta()));
    }
    out.push('\n');
    if rule.matchers.is_empty() {
        return;
    }

    const PREFIX: &str = "      Matchers  ";
    const CONTINUATION: &str = "                ";
    out.push_str(PREFIX);
    let mut columns_used = PREFIX.len();
    for (idx, matcher) in rule.matchers.iter().enumerate() {
        let comma = if idx + 1 == rule.matchers.len() {
            ""
        } else {
            ","
        };
        let matcher_width = measure_text_width(matcher) + comma.len();
        if idx > 0 {
            if columns_used + 1 + matcher_width > width {
                out.push('\n');
                out.push_str(CONTINUATION);
                columns_used = CONTINUATION.len();
            } else {
                out.push(' ');
                columns_used += 1;
            }
        }
        out.push_str(matcher);
        out.push_str(comma);
        columns_used += matcher_width;
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::config::Config;

    #[test]
    fn list_runs_without_panic_default_config() {
        let cfg = Config::default();
        // Plain list, no filters.
        list(&cfg, None, None, false, false, false).unwrap();
        // Class-only.
        list(&cfg, None, None, true, false, false).unwrap();
        // JSON output.
        list(&cfg, None, None, false, false, true).unwrap();
        // Lang + kind filters.
        list(&cfg, Some("javascript"), Some("sink"), false, true, false).unwrap();
    }

    #[test]
    fn text_keeps_rule_ids_copyable_in_every_group() {
        let rules = labels::enumerate_builtin_rules();
        let class = rules.iter().find(|rule| rule.is_class).unwrap().clone();
        let label = rules.iter().find(|rule| rule.is_gated).unwrap().clone();
        let mut custom = label.clone();
        custom.matchers = vec!["first.longMatcher".into(), "second.longMatcher".into()];
        custom.id = labels::custom_rule_id(&custom.language, &custom.kind, &custom.matchers);
        custom.enabled = false;
        custom.is_custom = true;
        custom.is_gated = false;

        let text = render_text(&[class.clone(), label.clone(), custom.clone()], 40);
        let text = console::strip_ansi_codes(&text);
        let (classes, remaining) = text.split_once("\nBuilt-in label rules\n").unwrap();
        let (built_in, custom_text) = remaining.split_once("\nCustom rules\n").unwrap();
        assert!(classes.contains(&class.id));
        assert!(built_in.starts_with(&format!("  {}\n", label.language)));
        assert!(built_in.contains(&label.id));
        assert!(built_in.contains(" · gated"));
        assert!(custom_text.contains(&custom.id));
        assert!(custom_text.contains(" · disabled"));
        assert!(
            custom_text
                .contains("Matchers  first.longMatcher,\n                second.longMatcher")
        );
    }
}
