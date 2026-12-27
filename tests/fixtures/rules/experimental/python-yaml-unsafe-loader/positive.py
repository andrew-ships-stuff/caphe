import yaml
def read(data):
    return yaml.load(data, Loader=yaml.UnsafeLoader)
