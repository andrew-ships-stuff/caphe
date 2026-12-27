import os
from flask import request

def read():
    return open(os.path.join("/srv/uploads", request.args["name"]), "rb")
