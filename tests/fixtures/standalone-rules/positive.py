import subprocess


def unsafe_python(command):
    return subprocess.run(command, shell=True, check=True)
