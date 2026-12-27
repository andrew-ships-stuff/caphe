def continue
  redirect_to url_from(params[:next]) || root_path, allow_other_host: false
end
