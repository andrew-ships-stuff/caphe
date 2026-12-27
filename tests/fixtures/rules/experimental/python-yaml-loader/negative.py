import yaml
def decode(data):
    return yaml.load(data, Loader=yaml.SafeLoader)
