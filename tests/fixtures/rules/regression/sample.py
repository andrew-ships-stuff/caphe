import os
import subprocess
from flask import request

def read():
    unsafe = open(os.path.join("/srv/uploads", request.args["name"]), "rb")
    safe = open(os.path.join("/srv/uploads", os.path.basename(request.args["name"])), "rb")
    subprocess.run(request.args["command"], shell=True, check=True)
    subprocess.run(["git", "status"], check=True)
    return unsafe, safe
