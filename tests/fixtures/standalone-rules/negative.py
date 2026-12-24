import subprocess


def safer_python(command):
    return subprocess.run(["echo", command], shell=False, check=True)
