use std::fs;
use std::os::unix::fs::PermissionsExt;

fn protect(path: &str) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
