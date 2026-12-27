import tarfile
def unpack(source, destination):
    tarfile.open(source).extractall(path=destination, filter="data")
