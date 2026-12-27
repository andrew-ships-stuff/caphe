def document(context)
  File.read(context.request.query_params["name"])
end
