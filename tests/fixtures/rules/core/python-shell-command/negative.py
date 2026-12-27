import subprocess
def run(command):
    subprocess.run(["git", "status"], check=True)
