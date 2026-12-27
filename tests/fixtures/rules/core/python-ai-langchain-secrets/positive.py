def restore(serialized):
    return loads(serialized, secrets_from_env=True)
