function render(sanitizer: any, modelOutput: string) {
  return sanitizer.bypassSecurityTrustHtml(modelOutput);
}
