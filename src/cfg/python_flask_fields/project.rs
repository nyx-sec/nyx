//! Follow an application's parser settings to the blueprints it registers.
use super::hooks::{AppSettings, ParserHooks};
use super::{PythonBindings, named};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;

type Blueprints = BTreeMap<String, AppSettings>;

#[derive(Debug, Default)]
pub struct FlaskRegistrations(BTreeMap<PathBuf, Arc<RouteFile>>);

#[derive(Debug, Default, Hash)]
struct RouteFile {
    registrations: Blueprints,
    shadowed_packages: BTreeSet<String>,
}

impl FlaskRegistrations {
    pub(crate) fn collect(root: &Path, files: &[PathBuf]) -> Option<Self> {
        let python: HashSet<_> = files
            .iter()
            .filter(|file| file.extension().is_some_and(|ext| ext == "py"))
            .map(PathBuf::as_path)
            .collect();
        if python.is_empty() {
            return None;
        }
        let mut registrations: BTreeMap<PathBuf, Blueprints> = BTreeMap::new();
        for &file in &python {
            let Ok(code) = std::fs::read(file) else {
                continue;
            };
            if !std::str::from_utf8(&code).is_ok_and(|s| s.contains("register_blueprint")) {
                continue;
            }
            let Some(tree) = crate::ast::python_registration_tree(&code, file, root) else {
                continue;
            };
            let bindings = PythonBindings::build(tree.root_node(), &code);
            let hooks = ParserHooks::get(tree.root_node(), &code, &bindings);
            let mut work = vec![tree.root_node()];
            while let Some(node) = work.pop() {
                work.extend(node.named_children(&mut node.walk()));
                if node.kind() != "call" {
                    continue;
                }
                let Some(callee) = node.child_by_field_name("function") else {
                    continue;
                };
                if !callee
                    .child_by_field_name("attribute")
                    .is_some_and(|method| method.utf8_text(&code) == Ok("register_blueprint"))
                {
                    continue;
                }
                let Some(app) = callee.child_by_field_name("object") else {
                    continue;
                };
                let Some(arg) = node
                    .child_by_field_name("arguments")
                    .and_then(|args| named(args).next())
                else {
                    continue;
                };
                let blueprint = if arg.kind() == "keyword_argument"
                    && arg
                        .child_by_field_name("name")
                        .is_some_and(|key| key.utf8_text(&code) == Ok("blueprint"))
                {
                    arg.child_by_field_name("value").unwrap_or(arg)
                } else {
                    arg
                };
                let target = if let Some(path) = bindings.qualify_imported_alias(blueprint, &code) {
                    imported_blueprint(root, file, &path, &python)
                } else if blueprint.kind() == "identifier" {
                    blueprint
                        .utf8_text(&code)
                        .ok()
                        .map(|name| (file.to_owned(), name.to_owned()))
                } else {
                    None
                };
                let Some((path, name)) = target else {
                    continue;
                };
                let mut config = hooks.app(app, &code, &bindings);
                // A custom parser cannot contribute a proven string source to this formatter.
                config.formatter &= !config.parser;
                registrations
                    .entry(path)
                    .or_default()
                    .entry(name)
                    .and_modify(|prior| {
                        // Any app with the default parser can deliver a request. Conversely,
                        // every app must use JSON for the implicit HTML sink to be excluded.
                        prior.parser &= config.parser;
                        prior.formatter |= config.formatter;
                    })
                    .or_insert(config);
            }
        }
        // The default registration gives the same result as no project information.
        let mut changed = BTreeMap::new();
        let locals = local_frameworks(&python);
        for &file in &python {
            let mut registered = registrations.remove(file).unwrap_or_default();
            registered.retain(|_, setting| *setting != AppSettings::default());
            let mut shadowed_packages = BTreeSet::new();
            if !locals.is_empty() {
                for dir in [Some(root), file.parent(), import_root(file, &python)]
                    .into_iter()
                    .flatten()
                {
                    if let Some(packages) = locals.get(dir) {
                        shadowed_packages.extend(packages.iter().cloned());
                    }
                }
            }
            if !registered.is_empty() || !shadowed_packages.is_empty() {
                changed.insert(
                    file.to_path_buf(),
                    Arc::new(RouteFile {
                        registrations: registered,
                        shadowed_packages,
                    }),
                );
            }
        }
        (!changed.is_empty()).then_some(Self(changed))
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        let mut hash = DefaultHasher::new();
        self.0.hash(&mut hash);
        hash.finish()
    }
}

fn imported_blueprint(
    root: &Path,
    file: &Path,
    path: &str,
    files: &HashSet<&Path>,
) -> Option<(PathBuf, String)> {
    let parts = path.trim_start_matches('.');
    let dots = path.len() - parts.len();
    let (module, name) = parts.rsplit_once('.').unwrap_or(("", parts));
    let mut dir = file.parent()?;
    if dots == 0 {
        // A source-layout package can be below the selected scan root.
        dir = import_root(file, files)?;
        if !dir.starts_with(root) {
            dir = root;
        }
    } else {
        for _ in 1..dots {
            dir = dir.parent()?;
        }
    }
    let module = module.replace('.', "/");
    let mut candidates = [Some(dir), (dots == 0 && dir != root).then_some(root)]
        .into_iter()
        .flatten()
        .map(|dir| dir.join(&module))
        .flat_map(|module| [module.with_extension("py"), module.join("__init__.py")])
        .filter(|p| files.contains(p.as_path()));
    let target = candidates.next()?;
    candidates
        .next()
        .is_none()
        .then(|| (target, name.to_owned()))
}

fn import_root<'a>(file: &'a Path, files: &HashSet<&Path>) -> Option<&'a Path> {
    let mut dir = file.parent()?;
    while files.contains(dir.join("__init__.py").as_path()) {
        dir = dir.parent()?;
    }
    Some(dir)
}

fn local_frameworks(files: &HashSet<&Path>) -> BTreeMap<PathBuf, BTreeSet<String>> {
    let mut roots = BTreeMap::<PathBuf, BTreeSet<String>>::new();
    for &file in files {
        let target = if file.file_name().is_some_and(|name| name == "__init__.py") {
            file.parent()
                .and_then(|dir| Some((dir.file_name()?.to_str()?, dir.parent()?)))
        } else {
            file.file_stem()
                .and_then(|s| Some((s.to_str()?, file.parent()?)))
        };
        if let Some((name @ ("flask" | "flask_apispec" | "marshmallow" | "webargs"), dir)) = target
        {
            roots
                .entry(dir.to_owned())
                .or_default()
                .insert(name.to_owned());
        }
    }
    roots
}

pub(super) fn external(path: &str) -> bool {
    let package = path.split('.').next().unwrap_or(path);
    REGISTRATIONS.with_borrow(|scope| {
        scope
            .as_ref()
            .is_none_or(|scope| !scope.shadowed_packages.contains(package))
    })
}

thread_local! {
    static REGISTRATIONS: RefCell<Option<Arc<RouteFile>>> = const { RefCell::new(None) };
}

pub(crate) struct FlaskRegistrationScope(Option<Arc<RouteFile>>);

impl FlaskRegistrationScope {
    pub(crate) fn enter(project: Option<&FlaskRegistrations>, file: &Path) -> Self {
        Self(REGISTRATIONS.replace(project.and_then(|p| p.0.get(file)).cloned()))
    }
}

impl Drop for FlaskRegistrationScope {
    fn drop(&mut self) {
        REGISTRATIONS.replace(self.0.take());
    }
}

pub(super) fn settings(name: &str) -> AppSettings {
    REGISTRATIONS.with_borrow(|file| {
        file.as_ref()
            .and_then(|settings| settings.registrations.get(name))
            .copied()
            .unwrap_or_default()
    })
}
