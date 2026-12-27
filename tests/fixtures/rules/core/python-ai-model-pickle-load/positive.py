def load_checkpoint(path):
    torch.load(path, map_location="cpu", weights_only=False)
