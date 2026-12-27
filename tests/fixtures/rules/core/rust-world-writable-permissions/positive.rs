use std::fs;
use std::os::unix::fs::PermissionsExt;

fn expose(path: &str) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap();
}
