use crate::errors::NyxResult;
use bytesize::ByteSize;
use console::style;
use std::fs;
use std::path::Path;

pub fn handle(verbose: bool, database_dir: &Path) -> NyxResult<()> {
    let mut entries = Vec::new();
    if database_dir.exists() {
        let directory = fs::read_dir(database_dir).map_err(|error| {
            format!(
                "Could not list indexes in {} ({error})",
                database_dir.display()
            )
        })?;
        entries.extend(
            directory
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sqlite")),
        );
    }

    if entries.is_empty() {
        println!("No indexed projects.");
        std::process::exit(0);
    }

    entries.sort();
    println!(
        "{}",
        style(format!("Indexed projects ({})", entries.len())).bold()
    );
    for path in entries {
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("unknown");
        println!("  {}", style(name).bold());

        if verbose {
            let metadata = fs::metadata(&path)
                .map_err(|error| format!("Could not read index {} ({error})", path.display()))?;
            let size = ByteSize::b(metadata.len());
            let modified = metadata.modified().map_err(|error| {
                format!(
                    "Could not read modification time for {} ({error})",
                    path.display()
                )
            })?;
            let updated = crate::utils::time::local_datetime(modified);
            println!("    {}", path.display());
            println!("    {}", style(format!("{size} · Updated {updated}")).dim());
        }
    }

    std::process::exit(0);
}
