function show(element) {
  element.textContent = new URLSearchParams(window.location.search).get('q');
}
