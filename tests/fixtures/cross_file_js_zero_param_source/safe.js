// Zero-argument helpers whose return value carries no page input.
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

function modeLabel() {
  const params = new URLSearchParams(window.location.search);
  return params.get('mode') === 'dark' ? 'Dark mode' : 'Light mode';
}

function loadHistory() {
  try {
    return JSON.parse(sessionStorage.getItem('history'));
  } catch (error) {
    console.warn('history unavailable', error);
  }
}

export function showSafe(el) {
  el.innerHTML = greeting();
  el.innerHTML = discardsQuery();
  el.innerHTML = overwritesQuery();
  el.innerHTML = sanitizesQuery();
  el.innerHTML = modeLabel();
  el.innerHTML = loadHistory();
}

export function sendHistory() {
  return fetch('/api/history', {
    method: 'POST',
    body: JSON.stringify({ history: loadHistory() }),
  });
}
