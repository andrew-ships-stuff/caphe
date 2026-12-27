def load_model(model):
    model.from_pretrained("example/model", trust_remote_code=False)
