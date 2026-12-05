//! `<lang>.auth.client_controlled_authorization`: an access decision taken
//! on a value the client sets.
//!
//! The language extractors record each role or admin test whose value comes
//! from the request (a header, query, form, cookie or path value) or from
//! the claims of a token nobody verified, and whose failing side answers
//! 401 or 403.  This check reports the ones whose granted side does
//! something: a sensitive operation, or a call that answers or forwards the
//! request.  The rule cannot see the deployment, so a header a gateway may
//! overwrite is still client data unless it is a known proxy identity
//! header; the findings carry medium confidence for that reason.

use super::checks::AuthFinding;
use super::config::AuthAnalysisRules;
use super::model::{AuthorizationModel, ClientOrigin, ClientRoleDecision};
use crate::patterns::Severity;

const SUFFIX: &str = "client_controlled_authorization";

/// Whether `rule_id` names this rule in any language.
pub(super) fn is_rule(rule_id: &str) -> bool {
    rule_id
        .rsplit_once('.')
        .is_some_and(|(_, suffix)| suffix == SUFFIX)
}

pub(super) fn check_client_controlled_authorization(
    model: &AuthorizationModel,
    rules: &AuthAnalysisRules,
) -> Vec<AuthFinding> {
    let mut findings = Vec::new();
    for (index, unit) in model.units.iter().enumerate() {
        if unit.client_role_decisions.is_empty() {
            continue;
        }
        if model.lang == "rust" {
            let mut routes = model
                .routes
                .iter()
                .filter(|r| r.unit_idx == index)
                .peekable();
            if routes.peek().is_some()
                && routes.all(|r| {
                    r.middleware_calls
                        .iter()
                        .any(|mw| rules.is_admin_guard(&mw.name, &mw.args))
                })
            {
                continue;
            }
        }
        for decision in &unit.client_role_decisions {
            let inside =
                |span: (usize, usize)| decision.granted.0 <= span.0 && span.1 <= decision.granted.1;
            let acts = decision.responds
                || unit.operations.iter().any(|op| {
                    op.sink_class.is_none_or(|c| c.is_auth_relevant()) && inside(op.span)
                });
            // An admin check on the server already covers the decision.
            let server_gated = unit
                .admin_gated_spans
                .iter()
                .any(|&(start, end)| start <= decision.span.0 && decision.span.1 <= end);
            if !acts || server_gated {
                continue;
            }
            findings.push(AuthFinding {
                rule_id: rules.rule_id(SUFFIX),
                severity: Severity::High,
                span: decision.span,
                message: message(decision),
            });
        }
    }
    findings
}

fn message(decision: &ClientRoleDecision) -> String {
    let key = decision.key.as_deref().unwrap_or("?");
    let source = match decision.origin {
        ClientOrigin::Header => format!("the request header `{key}`"),
        ClientOrigin::Query => format!("the query parameter `{key}`"),
        ClientOrigin::Form => format!("the form field `{key}`"),
        ClientOrigin::Cookie => format!("the cookie `{key}`"),
        ClientOrigin::PathParam => format!("the path parameter `{key}`"),
        ClientOrigin::Request => "request data".to_string(),
        ClientOrigin::UnverifiedToken => {
            format!("the claim `{key}` of a token whose signature is never checked")
        }
    };
    format!(
        "access decision `{}` trusts {source}, which the client controls; take the role from the server-side session or a verified token",
        decision.test
    )
}
