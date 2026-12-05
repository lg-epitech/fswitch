//! The help of a command that has commands of its own, which says how each of them is used.

use std::mem;

use clap::Command;

/// Gives `command`, and every command below it that has commands of its own, the usage of
/// each of those in place of a usage that only says that it takes one: everything that
/// there is to type but the options, which the help of the command itself lists.
pub(crate) fn expanded(mut command: Command) -> Command {
    // A command only knows the names that lead to it once it is built.
    command.build();
    expand(&mut command);
    command
}

/// Returns the usage of every command below `command` that has none of its own.
fn expand(command: &mut Command) -> Vec<String> {
    let mut usages = Vec::new();
    for below in command.get_subcommands_mut() {
        if below.get_name() == "help" {
            continue;
        }
        if below.has_subcommands() {
            usages.extend(expand(below));
            continue;
        }
        let usage = below.render_usage().to_string();
        usages.push(usage.trim_start_matches("Usage: ").trim().to_owned());
    }
    let name = command.get_bin_name().unwrap_or(command.get_name());
    let options = format!("`{name} <COMMAND> --help` lists the options of a command.");
    // Each on a line of its own, lined up behind `Usage: `.
    let usage = usages.join("\n       ");
    *command = mem::take(command).override_usage(usage).after_help(options);
    usages
}
