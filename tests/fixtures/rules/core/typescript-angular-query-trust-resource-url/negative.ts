function embed(route: any, sanitizer: any) {
  return sanitizer.bypassSecurityTrustResourceUrl('https://media.example/embed');
}
