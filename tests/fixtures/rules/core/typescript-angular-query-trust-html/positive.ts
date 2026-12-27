function display(route: any, sanitizer: any) {
  return sanitizer.bypassSecurityTrustHtml(route.snapshot.queryParams['markup']);
}
