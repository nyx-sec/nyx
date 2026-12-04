use super::AuthExtractor;
use super::common::{
    attach_route_handler, call_site_from_node, http_method_from_name, is_handler_reference,
    member_target, named_children, note_router_use, push_route_registration, router_binding_names,
    string_literal_value, visit_named_nodes,
};
use crate::auth_analysis::config::AuthAnalysisRules;
use crate::auth_analysis::model::{AuthorizationModel, CallSite, Framework};
use crate::utils::project::{DetectedFramework, FrameworkContext};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::{Node, Tree};

pub struct KoaExtractor;

impl AuthExtractor for KoaExtractor {
    fn supports(&self, lang: &str, framework_ctx: Option<&FrameworkContext>) -> bool {
        matches!(lang, "javascript" | "typescript")
            && framework_ctx.is_none_or(|ctx| ctx.allows(lang, DetectedFramework::Koa))
    }

    fn extract(
        &self,
        tree: &Tree,
        bytes: &[u8],
        path: &Path,
        rules: &AuthAnalysisRules,
        model: &mut AuthorizationModel,
    ) {
        let root = tree.root_node();
        let routers = router_binding_names(root, bytes, &["koaRouter", "router", "app", "koa"]);
        // Path-less `<router>.use(mw)` calls seen so far, per router.  A route
        // registered on the same router afterwards runs behind them.
        let mut uses: HashMap<String, Vec<CallSite>> = HashMap::new();
        visit_named_nodes(root, &mut |node| {
            if node.kind() != "call_expression" {
                return;
            }
            if note_router_use(node, bytes, &routers, &mut uses) {
                return;
            }
            maybe_collect_route(root, node, bytes, path, rules, &routers, &uses, model);
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_collect_route(
    root: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    path: &Path,
    rules: &AuthAnalysisRules,
    routers: &HashSet<String>,
    uses: &HashMap<String, Vec<CallSite>>,
    model: &mut AuthorizationModel,
) {
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    let Some((object_name, method_name)) = member_target(function, bytes) else {
        return;
    };
    let Some(method) = http_method_from_name(&method_name) else {
        return;
    };
    if !routers.contains(&object_name) {
        return;
    }

    let Some(arguments) = node.child_by_field_name("arguments") else {
        return;
    };
    let named_args = named_children(arguments);
    let Some(path_node) = named_args.first().copied() else {
        return;
    };
    let Some(route_path) = string_literal_value(path_node, bytes) else {
        return;
    };

    let Some((handler_idx, handler_expr)) = named_args
        .iter()
        .enumerate()
        .rev()
        .find(|(_, arg)| is_handler_reference(**arg))
    else {
        return;
    };

    let Some(handler) = attach_route_handler(
        root,
        *handler_expr,
        format!("{:?} {}", method, route_path),
        bytes,
        rules,
        model,
    ) else {
        return;
    };

    let mut middleware_calls: Vec<CallSite> = uses.get(&object_name).cloned().unwrap_or_default();
    middleware_calls.extend(
        named_args
            .get(1..handler_idx)
            .unwrap_or_default()
            .iter()
            .map(|middleware| call_site_from_node(*middleware, bytes)),
    );

    push_route_registration(
        model,
        Framework::Koa,
        method,
        route_path,
        path,
        handler,
        middleware_calls,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_analysis::config::build_auth_rules;
    use crate::auth_analysis::extract::common::collect_top_level_units;
    use crate::utils::config::Config;
    use tree_sitter::Parser;

    fn run(src: &str) -> AuthorizationModel {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(
                tree_sitter_javascript::LANGUAGE,
            ))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let bytes = src.as_bytes();
        let rules = build_auth_rules(&Config::default(), "javascript");
        let mut model = AuthorizationModel {
            lang: "javascript".into(),
            ..Default::default()
        };
        collect_top_level_units(tree.root_node(), bytes, &rules, &mut model);
        KoaExtractor.extract(&tree, bytes, Path::new("routes.js"), &rules, &mut model);
        model
    }

    #[test]
    fn route_middleware_sits_between_path_and_handler() {
        let model = run(r#"const Router = require('@koa/router');
const router = new Router();
router.get('/admin', requireAdmin, async (ctx) => { ctx.body = 'admin'; });
router.get('/open', async (ctx) => { ctx.body = 'open'; });
router.get();
router.get('/no-handler');
"#);
        let routes: Vec<(&str, &[String])> = model
            .routes
            .iter()
            .map(|r| (r.path.as_str(), r.middleware.as_slice()))
            .collect();
        assert_eq!(
            routes,
            vec![
                ("/admin", &["requireAdmin".to_string()][..]),
                ("/open", &[][..]),
            ]
        );
    }
}
