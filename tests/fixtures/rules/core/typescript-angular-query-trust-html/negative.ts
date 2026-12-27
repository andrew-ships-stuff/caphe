function display(route: any, sanitizer: any) {
  return sanitizer.sanitize('HTML', route.snapshot.queryParams['markup']);
}
