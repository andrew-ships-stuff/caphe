import { SecurityContext } from '@angular/core';

function display(route: any, sanitizer: any) {
  return sanitizer.sanitize(SecurityContext.HTML, route.snapshot.queryParams['markup']);
}
