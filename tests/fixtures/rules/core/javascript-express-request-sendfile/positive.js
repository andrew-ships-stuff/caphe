function serve(req, res) {
  res.sendFile(req.query.file);
}
