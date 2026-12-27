use std::process::Command;

fn run(cmd: &str) {
    let child = Command::new("sh").arg("-c").arg(cmd);
}