export async function renderPreview(frame) {
  const response = await window.fetch('https://content.example.invalid/preview');
  const html = await response.text();
  const parser = new DOMParser();
  const draft = parser.parseFromString('<html><body></body></html>', 'text/html');
  draft.body.innerHTML = html;
  frame.contentDocument?.write(draft.documentElement.outerHTML);
}

export async function attachPreview() {
  const response = await fetch('https://content.example.invalid/preview');
  const html = await response.text();
  const article = document.createElement('article');
  const alias = article;
  alias.innerHTML = html;
  document.body.appendChild(article);
}
