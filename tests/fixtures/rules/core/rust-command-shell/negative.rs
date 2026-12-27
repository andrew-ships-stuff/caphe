use std::process::Command;

fn run() {
    let child = Command::new("git").arg("status");
}