import os
from flask import request

def read():
    filename = os.path.basename(request.args["name"])
    return open(os.path.join("/srv/uploads", filename), "rb")
