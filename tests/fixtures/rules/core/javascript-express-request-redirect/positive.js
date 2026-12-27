function leave(req, res) {
  res.redirect(req.query.next);
}
