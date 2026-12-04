// Zero-argument helpers that read the page URL but do not return it.
function greeting() {
  return 'Welcome back';
}

function discardsQuery() {
  const params = new URLSearchParams(window.location.search);
  console.log(params.get('debug'));
  return 'static banner';
}

function overwritesQuery() {
  const params = new URLSearchParams(window.location.search);
  let text = params.get('text');
  text = 'fixed text';
  return text;
}

function sanitizesQuery() {
  const params = new URLSearchParams(window.location.search);
  return DOMPurify.sanitize(params.get('note'));
}

export function showSafe(el) {
  el.innerHTML = greeting();
  el.innerHTML = discardsQuery();
  el.innerHTML = overwritesQuery();
  el.innerHTML = sanitizesQuery();
}
