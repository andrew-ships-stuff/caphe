const { spawn } = require("child_process");

function run(dir) {
  return spawn("git status", { cwd: dir, shell: true });
}