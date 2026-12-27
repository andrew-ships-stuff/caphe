function show(element) {
  element.innerHTML = new URLSearchParams(window.location.search).get('q');
}
