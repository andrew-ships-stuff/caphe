def render(model_output)
  ERB::Util.html_escape(model_output)
end
