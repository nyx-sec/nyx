use crate::errors::NyxResult;
use crate::utils::get_project_info;
use console::style;
use std::path::Path;
use std::{env, fs};

pub fn handle(project: Option<String>, all: bool, database_dir: &Path) -> NyxResult<()> {
    if all {
        if database_dir.exists() {
            fs::remove_dir_all(database_dir).map_err(|error| {
                format!(
                    "Could not clear index data at {} ({error})",
                    database_dir.display()
                )
            })?;
            fs::create_dir_all(database_dir).map_err(|error| {
                format!(
                    "Could not recreate the index directory {} ({error})",
                    database_dir.display()
                )
            })?;
        }
        println!("{}", style("Cleared local index data.").green().bold());
    } else {
        let (project_name, db_path) = match project {
            Some(name) => {
                let path = database_dir.join(format!("{name}.sqlite"));
                (name, path)
            }
            None => {
                let current_dir = env::current_dir()
                    .map_err(|error| format!("Could not read the current directory ({error})"))?;
                get_project_info(&current_dir, database_dir).map_err(|error| {
                    format!(
                        "Could not identify project at {} ({error})",
                        current_dir.display()
                    )
                })?
            }
        };

        if db_path.exists() {
            fs::remove_file(&db_path).map_err(|error| {
                format!("Could not remove index {} ({error})", db_path.display())
            })?;
            println!(
                "{} {project_name}",
                style("Removed index for").green().bold()
            );
        } else {
            println!("No index found for {project_name}");
        }
    }

    std::process::exit(0);
}
